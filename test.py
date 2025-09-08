import os
import requests
import hashlib
from urllib.parse import urlparse, unquote
import mimetypes
import re

def calculate_file_hash(file_path):
    """Calculate MD5 hash of a file to check for duplicates."""
    hash_md5 = hashlib.md5()
    try:
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                hash_md5.update(chunk)
        return hash_md5.hexdigest()
    except IOError:
        return None

def is_safe_url(url):
    """Check if URL is potentially safe for downloading."""
    # Basic checks for suspicious patterns
    suspicious_patterns = [
        r"\.(exe|bat|cmd|sh|msi|jar|php|asp|aspx|js)$",
        r"\.(exe|bat|cmd|sh|msi|jar|php|asp|aspx|js)\?",
        r"\/etc\/passwd",
        r"\/proc\/",
        r"\.\.\/",  # Directory traversal attempts
    ]
    
    for pattern in suspicious_patterns:
        if re.search(pattern, url, re.IGNORECASE):
            return False
    
    return True

def get_valid_filename(url):
    """Extract a valid filename from URL or generate one."""
    parsed_url = urlparse(url)
    filename = unquote(os.path.basename(parsed_url.path))
    
    # If no filename in URL, generate one
    if not filename or '.' not in filename:
        # Try to get extension from content type
        content_type = requests.head(url, timeout=5, allow_redirects=True).headers.get('content-type', '')
        if content_type.startswith('image/'):
            ext = content_type.split('/')[-1]
            if ext == 'jpeg':
                ext = 'jpg'
            filename = f"image_{hashlib.md5(url.encode()).hexdigest()[:8]}.{ext}"
        else:
            filename = f"download_{hashlib.md5(url.encode()).hexdigest()[:8]}.bin"
    
    # Sanitize filename
    filename = re.sub(r'[^a-zA-Z0-9\.\_\-]', '_', filename)
    
    # Ensure it's not too long
    if len(filename) > 100:
        name, ext = os.path.splitext(filename)
        filename = name[:95] + ext
    
    return filename

def download_image(url, download_dir):
    """Download a single image with safety checks."""
    if not is_safe_url(url):
        print(f"✗ Skipping potentially unsafe URL: {url}")
        return False
    
    try:
        # Make HEAD request first to check headers
        head_response = requests.head(url, timeout=10, allow_redirects=True)
        head_response.raise_for_status()
        
        # Check important HTTP headers
        content_type = head_response.headers.get('content-type', '')
        content_length = head_response.headers.get('content-length')
        
        if not content_type.startswith('image/'):
            print(f"✗ URL does not point to an image: {url} (Content-Type: {content_type})")
            return False
        
        # Check if file size is reasonable (max 10MB)
        if content_length and int(content_length) > 10 * 1024 * 1024:
            print(f"✗ File too large: {url} ({int(content_length)/1024/1024:.2f} MB)")
            return False
        
        # Get the filename
        filename = get_valid_filename(url)
        filepath = os.path.join(download_dir, filename)
        
        # Check if file already exists with same name
        if os.path.exists(filepath):
            print(f"⚠ File already exists, skipping: {filename}")
            return False
        
        # Download the actual content
        response = requests.get(url, timeout=30, stream=True)
        response.raise_for_status()
        
        # Verify content type again
        if not response.headers.get('content-type', '').startswith('image/'):
            print(f"✗ Response is not an image: {url}")
            return False
        
        # Save the image
        with open(filepath, 'wb') as f:
            for chunk in response.iter_content(chunk_size=8192):
                f.write(chunk)
        
        # Check for duplicates by content hash
        file_hash = calculate_file_hash(filepath)
        if file_hash:
            # Check against all other files in directory
            for existing_file in os.listdir(download_dir):
                if existing_file != filename:
                    existing_path = os.path.join(download_dir, existing_file)
                    if calculate_file_hash(existing_path) == file_hash:
                        print(f"⚠ Duplicate content detected, removing: {filename}")
                        os.remove(filepath)
                        return False
        
        print(f"✓ Successfully downloaded: {filename}")
        return True
        
    except requests.exceptions.RequestException as e:
        print(f"✗ Error downloading {url}: {e}")
        return False
    except Exception as e:
        print(f"✗ Unexpected error with {url}: {e}")
        return False

def main():
    print("Welcome to the Secure Image Fetcher")
    print("A tool for mindfully collecting images from the web\n")
    
    # Create directory if it doesn't exist
    download_dir = "Fetched_Images"
    os.makedirs(download_dir, exist_ok=True)
    
    # Get URLs from user
    print("Enter image URLs (one per line). Press Enter on an empty line to finish:")
    urls = []
    while True:
        url = input().strip()
        if not url:
            break
        urls.append(url)
    
    if not urls:
        print("No URLs provided. Exiting.")
        return
    
    print(f"\nProcessing {len(urls)} URLs...\n")
    
    # Download each image
    success_count = 0
    for url in urls:
        if download_image(url, download_dir):
            success_count += 1
    
    print(f"\nDownload complete. {success_count} of {len(urls)} images fetched successfully.")
    print("Connection strengthened. Community enriched.")

if __name__ == "__main__":
    main()