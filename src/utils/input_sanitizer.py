# src/utils/input_sanitizer.py
from werkzeug.utils import secure_filename

def sanitize_filename(filename: str) -> str:
    """Sanitización especializada para nombres de archivo"""
    if not filename:
        return "unnamed_file"
    
    # Usar werkzeug's secure_filename como base
    safe_name = secure_filename(filename)
    
    # Limitar longitud adicional
    safe_name = safe_name[:255]
    
    return safe_name

def sanitize_message(message: str, max_length: int = 1000) -> str:
    """Recorta el mensaje. Escapar le toca a quien lo muestra (chat.html usa textContent)."""
    return message[:max_length].replace('\r', '').strip()
