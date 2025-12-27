from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List, Optional, Dict, Any
import re
import sqlite3
from datetime import datetime
import os
import csv
import json

app = FastAPI(
    title="Credit Card Validator API - Unlimited",
    description="Unlimited credit card validation with no restrictions",
    version="5.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

def init_db():
    conn = sqlite3.connect('card_validations.db')
    cursor = conn.cursor()
    
    # Buat table tanpa constraints ketat
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS validations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            input_format TEXT,
            card_number TEXT,
            cleaned_number TEXT,
            card_type TEXT,
            is_valid BOOLEAN,
            luhn_total INTEGER,
            fraud_risk TEXT,
            expiration_month TEXT,
            expiration_year TEXT,
            cvv TEXT,
            length INTEGER
        )
    ''')
    
    # Create index for faster queries
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_timestamp ON validations(timestamp)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_cleaned ON validations(cleaned_number)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_type ON validations(card_type)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_valid ON validations(is_valid)')
    
    conn.commit()
    conn.close()

init_db()

class ValidationRequest(BaseModel):
    card_input: str
    check_fraud: bool = True

class ValidationResponse(BaseModel):
    original_input: str
    card_number: str
    cleaned_number: str
    card_type: str
    is_valid: bool
    luhn_total: int
    luhn_remainder: int
    fraud_risk: str
    warnings: List[str]
    suggestions: List[str]
    formatted_card: str
    expiration_month: Optional[str] = None
    expiration_year: Optional[str] = None
    cvv: Optional[str] = None
    length: int

def parse_card_input(card_input: str) -> Dict[str, Any]:
    """Parse input tanpa batasan format"""
    result = {
        'card_number': '',
        'expiration_month': None,
        'expiration_year': None,
        'cvv': None
    }
    
    card_input = card_input.strip()
    
    # Coba semua kemungkinan format
    if '|' in card_input:
        parts = card_input.split('|')
        if len(parts) >= 1:
            result['card_number'] = parts[0].strip()
        if len(parts) >= 2:
            result['expiration_month'] = parts[1].strip()
        if len(parts) >= 3:
            result['expiration_year'] = parts[2].strip()
        if len(parts) >= 4:
            result['cvv'] = parts[3].strip()
    elif '/' in card_input:
        # Format: 5518277840623423/08/2027/693
        parts = card_input.split('/')
        if len(parts) >= 1:
            result['card_number'] = parts[0].strip()
        if len(parts) >= 2:
            result['expiration_month'] = parts[1].strip()
        if len(parts) >= 3:
            result['expiration_year'] = parts[2].strip()
        if len(parts) >= 4:
            result['cvv'] = parts[3].strip()
    else:
        # Anggap semua input adalah card number
        result['card_number'] = card_input
    
    return result

def clean_card_number(card_number: str) -> str:
    """Clean card number - accept any length"""
    return re.sub(r'[^\d]', '', card_number)

def luhn_check(card_number: str) -> Dict[str, Any]:
    """Luhn check untuk panjang berapapun"""
    if not card_number.isdigit():
        return {'is_valid': False, 'total': 0, 'remainder': 0}
    
    digits = [int(d) for d in card_number]
    total = 0
    
    for i, digit in enumerate(reversed(digits)):
        if i % 2 == 1:
            doubled = digit * 2
            if doubled >= 10:
                total += 1 + (doubled % 10)
            else:
                total += doubled
        else:
            total += digit
    
    return {
        'is_valid': total % 10 == 0,
        'total': total,
        'remainder': total % 10
    }

def identify_card_type(card_number: str) -> Dict[str, Any]:
    """Identify card type - relaxed rules"""
    CARD_TYPES = {
        'Visa': {'prefixes': ['4'], 'lengths': [13, 16, 19]},
        'MasterCard': {'prefixes': ['51', '52', '53', '54', '55', '2221-2720'], 'lengths': [16]},
        'American Express': {'prefixes': ['34', '37'], 'lengths': [15]},
        'Discover': {'prefixes': ['6011', '65'], 'lengths': [16, 19]},
        'JCB': {'prefixes': ['3528-3589'], 'lengths': [16, 19]},
        'Diners Club': {'prefixes': ['300-305', '36', '38'], 'lengths': [14, 16, 19]},
        'Maestro': {'prefixes': ['5018', '5020', '5038', '5893', '6304', '6759', '6761', '6762', '6763'], 'lengths': [12, 19]},
        'UnionPay': {'prefixes': ['62'], 'lengths': [16, 17, 18, 19]},
        'Unknown': {'prefixes': [], 'lengths': []}
    }
    
    for card_type, info in CARD_TYPES.items():
        if card_type == 'Unknown':
            continue
            
        for prefix in info['prefixes']:
            if '-' in prefix:
                start, end = map(int, prefix.split('-'))
                prefix_len = len(str(start))
                if len(card_number) >= prefix_len:
                    try:
                        card_prefix = int(card_number[:prefix_len])
                        if start <= card_prefix <= end:
                            return {'type': card_type, 'length_valid': True}
                    except:
                        pass
            elif card_number.startswith(prefix):
                return {'type': card_type, 'length_valid': True}
    
    return {'type': 'Unknown', 'length_valid': True}

@app.post("/validate", response_model=ValidationResponse)
async def validate_card(request: ValidationRequest):
    """Validate card with NO restrictions"""
    
    # Parse input
    parsed_input = parse_card_input(request.card_input)
    card_number_raw = parsed_input['card_number']
    
    if not card_number_raw:
        raise HTTPException(status_code=400, detail="No input provided")
    
    # Clean card number
    cleaned_number = clean_card_number(card_number_raw)
    
    if not cleaned_number:
        raise HTTPException(status_code=400, detail="No digits found")
    
    # Terima panjang berapapun, tapi minimal 8 digit untuk Luhn meaningful
    if len(cleaned_number) < 4:
        raise HTTPException(status_code=400, detail="Too short for validation")
    
    # Luhn check (bekerja untuk panjang berapapun)
    luhn_result = luhn_check(cleaned_number)
    
    # Identify card type
    card_info = identify_card_type(cleaned_number)
    
    # Basic fraud check
    fraud_risk = "Low"
    warnings = []
    
    if len(set(cleaned_number)) == 1:
        warnings.append("All digits are identical")
        fraud_risk = "High"
    
    if cleaned_number.startswith('0'):
        warnings.append("Starts with zero")
    
    # Check for test numbers
    test_patterns = [
        ('4' * 16, "Visa test pattern"),
        ('5' * 16, "MasterCard test pattern"),
        ('3' * 15, "Amex test pattern"),
        ('6' * 16, "Discover test pattern"),
        ('1' * 16, "Test pattern"),
        ('0' * 16, "Zero pattern")
    ]
    
    for pattern, message in test_patterns:
        if cleaned_number == pattern:
            warnings.append(f"Test card detected: {message}")
            fraud_risk = "High"
            break
    
    # Format for display
    if len(cleaned_number) <= 4:
        formatted_card = cleaned_number
    elif len(cleaned_number) == 15:  # Amex
        formatted_card = f"{cleaned_number[:4]} {cleaned_number[4:10]} {cleaned_number[10:]}"
    else:
        # Group by 4, sisa di akhir
        groups = []
        for i in range(0, len(cleaned_number), 4):
            groups.append(cleaned_number[i:i+4])
        formatted_card = ' '.join(groups)
    
    # Suggestions
    suggestions = []
    if not luhn_result['is_valid']:
        suggestions.append(f"Luhn check failed. Checksum should be {(10 - luhn_result['remainder']) % 10}")
    
    if len(cleaned_number) not in [13, 15, 16, 19]:
        suggestions.append(f"Unusual length: {len(cleaned_number)} digits")
    
    # Save to DB
    conn = sqlite3.connect('card_validations.db')
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO validations 
        (card_number, cleaned_number, card_type, is_valid, luhn_total, fraud_risk, 
         expiration_month, expiration_year, cvv, length)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (
        request.card_input,
        cleaned_number,
        card_info['type'],
        luhn_result['is_valid'],
        luhn_result['total'],
        fraud_risk,
        parsed_input['expiration_month'],
        parsed_input['expiration_year'],
        parsed_input['cvv'],
        len(cleaned_number)
    ))
    conn.commit()
    conn.close()
    
    # Mask card number
    masked_number = cleaned_number
    if len(cleaned_number) >= 8:
        masked_number = f"{cleaned_number[:4]}******{cleaned_number[-4:]}"
    
    return ValidationResponse(
        original_input=request.card_input,
        card_number=masked_number,
        cleaned_number=cleaned_number,
        card_type=card_info['type'],
        is_valid=luhn_result['is_valid'],
        luhn_total=luhn_result['total'],
        luhn_remainder=luhn_result['remainder'],
        fraud_risk=fraud_risk,
        warnings=warnings,
        suggestions=suggestions,
        formatted_card=formatted_card,
        expiration_month=parsed_input['expiration_month'],
        expiration_year=parsed_input['expiration_year'],
        cvv=parsed_input['cvv'],
        length=len(cleaned_number)
    )

@app.post("/validate/batch")
async def batch_validate(card_inputs: List[str]):
    """Batch validate unlimited cards"""
    results = []
    
    for card_input in card_inputs[:10000]:  # Batas 10,000 untuk safety
        try:
            # Reuse single validation logic
            parsed_input = parse_card_input(card_input)
            cleaned_number = clean_card_number(parsed_input['card_number'])
            
            if not cleaned_number or len(cleaned_number) < 4:
                results.append({
                    'input': card_input,
                    'is_valid': False,
                    'error': 'Invalid input',
                    'card_type': 'Unknown',
                    'length': 0,
                    'luhn_total': 0
                })
                continue
            
            luhn_result = luhn_check(cleaned_number)
            card_info = identify_card_type(cleaned_number)
            
            # Fraud check
            fraud_risk = "Low"
            if len(set(cleaned_number)) == 1:
                fraud_risk = "High"
            
            result = {
                'input': card_input,
                'cleaned': cleaned_number,
                'card_type': card_info['type'],
                'is_valid': luhn_result['is_valid'],
                'luhn_total': luhn_result['total'],
                'length': len(cleaned_number),
                'fraud_risk': fraud_risk,
                'warnings': []
            }
            
            if cleaned_number.startswith('0'):
                result['warnings'].append("Starts with zero")
            
            results.append(result)
            
            # Save to DB
            conn = sqlite3.connect('card_validations.db')
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO validations 
                (card_number, cleaned_number, card_type, is_valid, luhn_total, fraud_risk, length)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (
                card_input,
                cleaned_number,
                card_info['type'],
                luhn_result['is_valid'],
                luhn_result['total'],
                fraud_risk,
                len(cleaned_number)
            ))
            conn.commit()
            conn.close()
            
        except Exception as e:
            results.append({
                'input': card_input,
                'is_valid': False,
                'error': str(e)
            })
    
    return {
        'total_processed': len(results),
        'valid_count': sum(1 for r in results if r.get('is_valid', False)),
        'invalid_count': sum(1 for r in results if not r.get('is_valid', True)),
        'results': results
    }

@app.get("/stats")
async def get_stats():
    """Get unlimited stats"""
    conn = sqlite3.connect('card_validations.db')
    cursor = conn.cursor()
    
    cursor.execute('SELECT COUNT(*) FROM validations')
    total = cursor.fetchone()[0]
    
    cursor.execute('SELECT COUNT(*) FROM validations WHERE is_valid = 1')
    valid = cursor.fetchone()[0]
    
    cursor.execute('''
        SELECT card_type, COUNT(*) as count 
        FROM validations 
        GROUP BY card_type 
        ORDER BY count DESC
        LIMIT 10
    ''')
    by_type = {row[0]: row[1] for row in cursor.fetchall()}
    
    cursor.execute('''
        SELECT fraud_risk, COUNT(*) as count 
        FROM validations 
        GROUP BY fraud_risk 
        ORDER BY count DESC
    ''')
    by_fraud = {row[0]: row[1] for row in cursor.fetchall()}
    
    cursor.execute('''
        SELECT AVG(length) FROM validations WHERE length > 0
    ''')
    avg_length = cursor.fetchone()[0]
    
    conn.close()
    
    return {
        'total_validations': total,
        'valid_cards': valid,
        'invalid_cards': total - valid,
        'validity_rate': round((valid / total * 100), 2) if total > 0 else 0,
        'top_card_types': by_type,
        'fraud_distribution': by_fraud,
        'average_length': round(avg_length, 2) if avg_length else 0,
        'last_updated': datetime.now().isoformat()
    }

@app.get("/stats/detailed")
async def get_detailed_stats():
    """Get detailed statistics"""
    conn = sqlite3.connect('card_validations.db')
    cursor = conn.cursor()
    
    cursor.execute('SELECT COUNT(*) FROM validations')
    total = cursor.fetchone()[0]
    
    cursor.execute('SELECT COUNT(*) FROM validations WHERE is_valid = 1')
    valid = cursor.fetchone()[0]
    
    cursor.execute('SELECT COUNT(*) FROM validations WHERE is_valid = 0')
    invalid = cursor.fetchone()[0]
    
    cursor.execute('''
        SELECT card_type, COUNT(*) as count 
        FROM validations 
        GROUP BY card_type 
        ORDER BY count DESC
    ''')
    by_type = [{'type': row[0], 'count': row[1]} for row in cursor.fetchall()]
    
    cursor.execute('''
        SELECT fraud_risk, COUNT(*) as count 
        FROM validations 
        GROUP BY fraud_risk 
        ORDER BY count DESC
    ''')
    by_fraud_risk = [{'risk': row[0], 'count': row[1]} for row in cursor.fetchall()]
    
    cursor.execute('''
        SELECT DATE(timestamp) as date, COUNT(*) as count 
        FROM validations 
        GROUP BY DATE(timestamp) 
        ORDER BY date DESC 
        LIMIT 30
    ''')
    daily_counts = [{'date': row[0], 'count': row[1]} for row in cursor.fetchall()]
    
    cursor.execute('''
        SELECT cleaned_number, COUNT(*) as duplicates 
        FROM validations 
        GROUP BY cleaned_number 
        HAVING COUNT(*) > 1 
        ORDER BY duplicates DESC 
        LIMIT 20
    ''')
    duplicates = [{'number': mask_card(row[0]), 'count': row[1]} for row in cursor.fetchall()]
    
    cursor.execute('''
        SELECT length, COUNT(*) as count 
        FROM validations 
        WHERE length > 0 
        GROUP BY length 
        ORDER BY count DESC
        LIMIT 10
    ''')
    common_lengths = [{'length': row[0], 'count': row[1]} for row in cursor.fetchall()]
    
    cursor.execute('''
        SELECT strftime('%H', timestamp) as hour, COUNT(*) as count 
        FROM validations 
        GROUP BY hour 
        ORDER BY hour
    ''')
    hourly_activity = [{'hour': row[0], 'count': row[1]} for row in cursor.fetchall()]
    
    conn.close()
    
    return {
        'summary': {
            'total': total,
            'valid': valid,
            'invalid': invalid,
            'validity_rate': round((valid / total * 100), 2) if total > 0 else 0,
            'invalidity_rate': round((invalid / total * 100), 2) if total > 0 else 0
        },
        'by_card_type': by_type,
        'by_fraud_risk': by_fraud_risk,
        'daily_counts': daily_counts,
        'hourly_activity': hourly_activity,
        'duplicate_cards': duplicates,
        'common_lengths': common_lengths,
        'last_updated': datetime.now().isoformat()
    }

@app.get("/recent")
async def get_recent(limit: int = 10000):  # Default tinggi untuk menampilkan banyak
    """Get recent validations - parameter limit"""
    conn = sqlite3.connect('card_validations.db')
    cursor = conn.cursor()
    
    # Jika limit 0 atau negatif, tampilkan semua
    if limit <= 0:
        cursor.execute('''
            SELECT id, timestamp, card_number, card_type, is_valid, luhn_total, fraud_risk, length 
            FROM validations 
            ORDER BY timestamp DESC
        ''')
    else:
        cursor.execute('''
            SELECT id, timestamp, card_number, card_type, is_valid, luhn_total, fraud_risk, length 
            FROM validations 
            ORDER BY timestamp DESC 
            LIMIT ?
        ''', (limit,))
    
    recent = [
        {
            'id': row[0],
            'timestamp': row[1],
            'card_masked': mask_card(row[2]),
            'card_type': row[3],
            'is_valid': bool(row[4]),
            'luhn_total': row[5],
            'fraud_risk': row[6],
            'length': row[7]
        }
        for row in cursor.fetchall()
    ]
    
    conn.close()
    return {
        'total': len(recent),
        'recent_validations': recent,
        'showing_all': limit <= 0
    }

@app.get("/all")
async def get_all_validations():
    """Get ALL validations from database"""
    conn = sqlite3.connect('card_validations.db')
    cursor = conn.cursor()
    
    cursor.execute('''
        SELECT id, timestamp, card_number, cleaned_number, card_type, 
               is_valid, luhn_total, fraud_risk, expiration_month, 
               expiration_year, cvv, length
        FROM validations 
        ORDER BY timestamp DESC
    ''')
    
    columns = [description[0] for description in cursor.description]
    all_data = []
    
    for row in cursor.fetchall():
        item = dict(zip(columns, row))
        # Mask sensitive data
        item['card_masked'] = mask_card(item['card_number'])
        # Clean up values
        if item['cvv']:
            item['cvv_masked'] = '***'
        if item['expiration_year']:
            item['expiration_year_short'] = str(item['expiration_year'])[-2:]
        all_data.append(item)
    
    conn.close()
    
    return {
        'total': len(all_data),
        'validations': all_data,
        'last_updated': datetime.now().isoformat()
    }

@app.get("/export/csv")
async def export_to_csv():
    """Export all data to CSV format"""
    conn = sqlite3.connect('card_validations.db')
    cursor = conn.cursor()
    
    cursor.execute('''
        SELECT timestamp, card_type, is_valid, luhn_total, fraud_risk, 
               expiration_month, expiration_year, length, cleaned_number
        FROM validations 
        ORDER BY timestamp DESC
    ''')
    
    # Prepare CSV content
    csv_content = "Timestamp,Card Type,Status,Luhn Total,Fraud Risk,Exp Month,Exp Year,Length,Cleaned Number (First 4)\n"
    
    for row in cursor.fetchall():
        timestamp, card_type, is_valid, luhn_total, fraud_risk, exp_month, exp_year, length, cleaned = row
        status = "VALID" if is_valid else "INVALID"
        cleaned_display = cleaned[:4] + "****" if cleaned and len(cleaned) >= 4 else "N/A"
        csv_content += f'"{timestamp}","{card_type}","{status}",{luhn_total},"{fraud_risk}","{exp_month or ""}","{exp_year or ""}",{length},"{cleaned_display}"\n'
    
    conn.close()
    
    return {
        'filename': f'card_validations_{datetime.now().strftime("%Y%m%d_%H%M%S")}.csv',
        'csv_content': csv_content,
        'total_records': csv_content.count('\n') - 1  # Subtract header
    }

@app.get("/search/{query}")
async def search_validations(query: str):
    """Search validations by card number, type, or status"""
    conn = sqlite3.connect('card_validations.db')
    cursor = conn.cursor()
    
    search_query = f"%{query}%"
    
    cursor.execute('''
        SELECT id, timestamp, card_number, card_type, is_valid, luhn_total, fraud_risk, length
        FROM validations 
        WHERE card_number LIKE ? 
           OR cleaned_number LIKE ?
           OR card_type LIKE ?
           OR fraud_risk LIKE ?
        ORDER BY timestamp DESC
        LIMIT 100
    ''', (search_query, search_query, search_query, search_query))
    
    results = [
        {
            'id': row[0],
            'timestamp': row[1],
            'card_masked': mask_card(row[2]),
            'card_type': row[3],
            'is_valid': bool(row[4]),
            'luhn_total': row[5],
            'fraud_risk': row[6],
            'length': row[7]
        }
        for row in cursor.fetchall()
    ]
    
    conn.close()
    
    return {
        'query': query,
        'total_found': len(results),
        'results': results
    }

def mask_card(card_input: str) -> str:
    """Mask card number for display"""
    if not card_input:
        return ""
    
    # Extract numbers
    numbers = re.findall(r'\d+', card_input)
    if numbers:
        full_number = ''.join(numbers)
        if len(full_number) >= 8:
            return f"{full_number[:4]}******{full_number[-4:]}"
        elif len(full_number) >= 4:
            return f"{full_number[:4]}****"
    return card_input[:10] + "..." if len(card_input) > 10 else card_input

@app.get("/health")
async def health_check():
    """Health check endpoint"""
    conn = sqlite3.connect('card_validations.db')
    cursor = conn.cursor()
    
    try:
        cursor.execute('SELECT COUNT(*) FROM validations')
        total = cursor.fetchone()[0]
        return {
            'status': 'healthy',
            'database': 'connected',
            'total_records': total,
            'timestamp': datetime.now().isoformat()
        }
    except Exception as e:
        return {
            'status': 'unhealthy',
            'error': str(e),
            'timestamp': datetime.now().isoformat()
        }
    finally:
        conn.close()

if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("PORT", 8000))
    uvicorn.run(app, host="0.0.0.0", port=port)