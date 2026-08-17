import os
import re
import uuid
import shutil
import magic
from pathlib import Path
from fastapi import FastAPI, UploadFile, File, HTTPException, status

app = FastAPI(title="Safe File Intake API")

# Configuration
QUARANTINE_DIR = Path("./storage/quarantine").resolve()
PERMANENT_DIR = Path("./storage/permanent").resolve()
MAX_FILE_SIZE = 5 * 1024 * 1024  # 5 MB Limit

# Explicit allowlist of acceptable extensions and real MIME types
ALLOWED_MIME_TYPES = {
    "image/jpeg": [".jpg", ".jpeg"],
    "image/png": [".png"],
    "application/pdf": [".pdf"],
}

# Ensure storage directories exist with restricted permissions
QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
PERMANENT_DIR.mkdir(parents=True, exist_ok=True)


def sanitize_filename(filename: str) -> str:
    """
    Prevents path traversal attacks (../) and strips dangerous special characters.
    """
    # 1. Extract basename to strip directory paths (e.g., ../../../etc/passwd -> passwd)
    basename = Path(filename).name
    
    # 2. Allow only alphanumeric, underscores, hyphens, and dots
    safe_name = re.sub(r'[^a-zA-Z0-9_\-\.]', '_', basename)
    
    # 3. Prevent hidden files or relative dots (e.g., .htaccess or ..)
    if safe_name.startswith('.'):
        safe_name = f"file_{safe_name.lstrip('.')}"
        
    return safe_name or "uploaded_file"


def validate_magic_bytes(file_path: Path) -> str:
    """
    Reads file magic bytes/header from disk to determine actual file type.
    """
    mime = magic.Magic(mime=True)
    detected_mime = mime.from_file(str(file_path))
    return detected_mime


@app.post("/upload")
async def upload_file(file: UploadFile = File(...)):
    # --- STEP 1: Sanitize Filename ---
    original_filename = file.filename or "file"
    safe_name = sanitize_filename(original_filename)
    
    # Generate unique ID to prevent overwriting existing files
    unique_id = uuid.uuid4().hex
    quarantine_path = QUARANTINE_DIR / f"{unique_id}_{safe_name}"
    
    # Ensure path stays within Quarantine directory (Path Traversal Protection)
    if not quarantine_path.resolve().is_relative_to(QUARANTINE_DIR):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid file path detected."
        )

    # --- STEP 2: Stream File to Quarantine & Check Size Limit ---
    file_size = 0
    try:
        with open(quarantine_path, "wb") as buffer:
            while chunk := await file.read(1024 * 64):  # Read in 64KB chunks
                file_size += len(chunk)
                if file_size > MAX_FILE_SIZE:
                    raise HTTPException(
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                        detail=f"File exceeds maximum limit of {MAX_FILE_SIZE / (1024 * 1024)} MB."
                    )
                buffer.write(chunk)
    except Exception as e:
        # Cleanup quarantine if streaming fails or size limit is hit
        if quarantine_path.exists():
            quarantine_path.unlink()
        raise e

    # --- STEP 3: Magic Bytes Inspection & Extension Check ---
    try:
        detected_mime = validate_magic_bytes(quarantine_path)
        file_ext = Path(safe_name).suffix.lower()

        # Check if detected MIME type is allowed
        if detected_mime not in ALLOWED_MIME_TYPES:
            raise HTTPException(
                status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                detail=f"Disallowed file content type detected: {detected_mime}"
            )

        # Ensure extension matches the verified MIME type
        if file_ext not in ALLOWED_MIME_TYPES[detected_mime]:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="File extension does not match true file signature."
            )

        # --- STEP 4: Move from Quarantine to Permanent Storage ---
        permanent_path = PERMANENT_DIR / f"{unique_id}_{safe_name}"
        shutil.move(quarantine_path, permanent_path)

        return {
            "status": "success",
            "filename": safe_name,
            "detected_mime": detected_mime,
            "stored_as": permanent_path.name
        }

    finally:
        # Guarantee quarantine directory cleanup
        if quarantine_path.exists():
            quarantine_path.unlink()