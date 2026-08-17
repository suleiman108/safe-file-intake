import pytest
from io import BytesIO
from fastapi.testclient import TestClient
from main import app, QUARANTINE_DIR, PERMANENT_DIR

client = TestClient(app)

# Test 1: Path Traversal Attack
def test_path_traversal():
    payload = b"%PDF-1.4 real pdf header bytes..."
    file_data = {"file": ("../../../../etc/passwd.pdf", BytesIO(payload), "application/pdf")}
    
    response = client.post("/upload", files=file_data)
    
    assert response.status_code == 200
    # Verifies directory path was stripped and saved safely as passwd.pdf
    assert response.json()["filename"] == "passwd.pdf"
    assert not (PERMANENT_DIR / "../../../../etc/passwd.pdf").exists()

# Test 2: Extension Spoofing (Malicious Executable renamed to .png)
def test_extension_spoofing():
    # Shell script masquerading as PNG
    malicious_payload = b"#!/bin/bash\necho 'hacked'"
    file_data = {"file": ("evil_script.png", BytesIO(malicious_payload), "image/png")}
    
    response = client.post("/upload", files=file_data)
    
    assert response.status_code == 415
    assert "Disallowed file content type" in response.json()["detail"]

# Test 3: Over-Sized File Attack
def test_oversized_file():
    large_payload = b"A" * (6 * 1024 * 1024)  # 6 MB (Limit is 5 MB)
    file_data = {"file": ("big_file.pdf", BytesIO(large_payload), "application/pdf")}
    
    response = client.post("/upload", files=file_data)
    
    assert response.status_code == 413
    assert "File exceeds maximum limit" in response.json()["detail"]

# Test 4: File Extension / Magic Byte Mismatch
def test_extension_mismatch():
    # Valid PNG Magic Bytes header (`\x89PNG\r\n\x1a\n`), but uploaded as .pdf
    valid_png_header = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
    file_data = {"file": ("fake_doc.pdf", BytesIO(valid_png_header), "application/pdf")}
    
    response = client.post("/upload", files=file_data)
    
    assert response.status_code == 400
    assert "File extension does not match" in response.json()["detail"]