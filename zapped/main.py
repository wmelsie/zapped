from zapped.gui.main_app import ZappedApp
import os


def main():
    # Create necessary directories
    os.makedirs('data', exist_ok=True)
    os.makedirs('reports', exist_ok=True)

    # Start the application
    app = ZappedApp()
    app.run()


if __name__ == "__main__":
    main()