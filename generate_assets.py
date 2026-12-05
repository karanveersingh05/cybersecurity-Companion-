"""
Asset Generator for Cybersecurity Companion
Creates professional icons and logos using PIL
"""
import os
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont, ImageFilter

# Setup paths
BASE_DIR = Path(__file__).parent
ASSETS_DIR = BASE_DIR / "assets"
ASSETS_DIR.mkdir(exist_ok=True)

# Colors
COLOR_PRIMARY = "#3498db"   # Blue
COLOR_DARK = "#2c3e50"      # Dark Blue
COLOR_ACCENT = "#e74c3c"    # Red
COLOR_TEXT = "#ecf0f1"      # Light Gray

def create_icon():
    """Create application icon (ICO and PNG)"""
    size = (256, 256)
    img = Image.new('RGBA', size, (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    
    # Shield shape (background)
    shield_coords = [
        (128, 20),   # Top point
        (230, 60),   # Top right
        (230, 160),  # Right curve start
        (128, 240),  # Bottom point
        (26, 160),   # Left curve start
        (26, 60),    # Top left
    ]
    draw.polygon(shield_coords, fill=COLOR_DARK, outline=COLOR_PRIMARY, width=8)
    
    # Lock body
    # Use bounding box for rectangle: [(x0, y0), (x1, y1)]
    lock_body = [
        (88, 110),
        (168, 180)
    ]
    draw.rectangle(lock_body, fill=COLOR_PRIMARY)

    
    # Lock shackle
    draw.arc((88, 70, 168, 150), 180, 0, fill=COLOR_TEXT, width=8)
    
    # Save as PNG
    png_path = ASSETS_DIR / "icon.png"
    img.save(png_path)
    print(f"Created {png_path}")
    
    # Save as ICO (with multiple sizes)
    ico_path = ASSETS_DIR / "icon.ico"
    img.save(ico_path, format='ICO', sizes=[(256, 256), (128, 128), (64, 64), (48, 48), (32, 32), (16, 16)])
    print(f"Created {ico_path}")

def create_logo():
    """Create dashboard logo"""
    width = 400
    height = 100
    img = Image.new('RGBA', (width, height), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    
    # Shield icon (smaller)
    icon_size = 60
    margin = 20
    
    # Simple shield
    shield_pts = [
        (margin + 30, margin),             # Top
        (margin + 60, margin + 15),        # Top Right
        (margin + 60, margin + 45),        # Right Curve
        (margin + 30, margin + 70),        # Bottom
        (margin, margin + 45),             # Left Curve
        (margin, margin + 15)              # Top Left
    ]
    draw.polygon(shield_pts, fill=COLOR_PRIMARY)
    
    # Text placeholder (simple shapes for letters as we might not have fonts)
    # Using basic shapes to simulate "CYBER SEC"
    # C
    start_x = 100
    draw.arc((start_x, 25, start_x+40, 75), 60, 300, fill=COLOR_DARK, width=6)
    
    # S
    start_x += 50
    draw.line((start_x, 25, start_x+30, 25), fill=COLOR_DARK, width=6)
    draw.line((start_x, 25, start_x, 50), fill=COLOR_DARK, width=6)
    draw.line((start_x, 50, start_x+30, 50), fill=COLOR_DARK, width=6)
    draw.line((start_x+30, 50, start_x+30, 75), fill=COLOR_DARK, width=6)
    draw.line((start_x, 75, start_x+30, 75), fill=COLOR_DARK, width=6)
    
    # Save
    logo_path = ASSETS_DIR / "logo.png"
    img.save(logo_path)
    print(f"Created {logo_path}")

if __name__ == "__main__":
    print("Generating assets...")
    try:
        create_icon()
        create_logo()
        print("[OK] All assets generated successfully!")
    except Exception as e:
        print(f"[ERROR] Error generating assets: {e}")

