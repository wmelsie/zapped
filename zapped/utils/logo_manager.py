# zapped/utils/logo_manager.py
import os
import logging
from PIL import Image, ImageTk
import tkinter as tk
from typing import Optional, Tuple

logger = logging.getLogger(__name__)


class LogoManager:
    """Manage ZAPPED logo loading and processing"""

    def __init__(self):
        self.logo_paths = [
            "assets/logo.png",
            "assets/zapped_logo.png",
            "logo.png",
            "zapped_logo.png",
            os.path.join(os.path.dirname(__file__), "..", "assets", "logo.png")
        ]
        self.logo_image = None
        self.logo_photo = None

    def find_logo(self) -> Optional[str]:
        """Find logo file in possible locations"""
        for path in self.logo_paths:
            if os.path.exists(path):
                logger.info(f"Found logo at: {path}")
                return path
        logger.warning("Logo not found in any known location")
        return None

    def load_logo(self, size: Tuple[int, int] = (200, 200)) -> Optional[ImageTk.PhotoImage]:
        """Load and resize logo"""
        try:
            logo_path = self.find_logo()
            if not logo_path:
                return None

            # Load and resize image
            self.logo_image = Image.open(logo_path)
            self.logo_image = self.logo_image.resize(size, Image.Resampling.LANCZOS)

            # Convert to PhotoImage for tkinter
            self.logo_photo = ImageTk.PhotoImage(self.logo_image)
            logger.info(f"Loaded logo with size: {size}")
            return self.logo_photo

        except Exception as e:
            logger.error(f"Error loading logo: {e}")
            return None

    def create_default_logo(self, text: str = "ZAPPED") -> ImageTk.PhotoImage:
        """Create a default logo if none exists"""
        try:
            from PIL import ImageDraw, ImageFont

            # Create a dark red background with white text
            width, height = 200, 200
            image = Image.new('RGB', (width, height), color='#8B0000')  # Dark red

            draw = ImageDraw.Draw(image)

            # Add border
            draw.rectangle([5, 5, width - 5, height - 5], outline='white', width=3)

            # Add text (simple implementation - you might need to adjust)
            try:
                # Try to load a font
                font = ImageFont.truetype("arial.ttf", 40)
            except:
                font = ImageFont.load_default()

            # Draw ZAPPED text
            text_bbox = draw.textbbox((0, 0), text, font=font)
            text_width = text_bbox[2] - text_bbox[0]
            text_height = text_bbox[3] - text_bbox[1]

            position = ((width - text_width) // 2, (height - text_height) // 2)
            draw.text(position, text, fill='white', font=font)

            # Add lightning bolt symbol
            draw.polygon([
                (width // 2, height // 4),
                (width // 2 + 20, height // 2),
                (width // 2 - 10, height // 2),
                (width // 2 + 10, 3 * height // 4),
                (width // 2 - 20, 3 * height // 4)
            ], fill='white')

            self.logo_image = image
            self.logo_photo = ImageTk.PhotoImage(image)
            logger.info("Created default ZAPPED logo")
            return self.logo_photo

        except Exception as e:
            logger.error(f"Error creating default logo: {e}")
            return None

    def get_logo(self, size: Tuple[int, int] = (200, 200)) -> ImageTk.PhotoImage:
        """Get logo, create default if not found"""
        logo = self.load_logo(size)
        if not logo:
            logo = self.create_default_logo()
        return logo