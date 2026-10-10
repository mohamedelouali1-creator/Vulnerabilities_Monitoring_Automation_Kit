from PySide6.QtWidgets import (
    QApplication, QWidget, QVBoxLayout, QCheckBox, QLabel, QFrame
)
from PySide6.QtCore import Qt, QTimer, QThread, Signal
import sys
import os

# Add parent directory to sys.path to import from Scrapers
sys.path.append(os.path.join(os.path.dirname(__file__), '..'))

# Import extraction functions from extract.py
from extract import (
    fetch_and_store_nist, fetch_and_store_esante, fetch_and_store_cisco,
    fetch_and_store_nca, fetch_and_store_github, fetch_and_store_certfr
)

class ExtractionWorker(QThread):
    source_attempt = Signal(str, int, bool)  # source, attempt, success
    all_completed = Signal()

    def __init__(self, sources, max_retries=3, retry_delay=15):
        super().__init__()
        self.sources = sources
        self.max_retries = max_retries
        self.retry_delay = retry_delay
        self.source_functions = {
            'NIST': fetch_and_store_nist,
            'eSanté': fetch_and_store_esante,
            'Cisco': fetch_and_store_cisco,
            'NCA': fetch_and_store_nca,
            'GitHub': fetch_and_store_github,
            'CERT-FR': fetch_and_store_certfr
        }

    def run(self):
        import time
        for source in self.sources:
            func = self.source_functions.get(source)
            attempt = 0
            success = False
            while attempt <= self.max_retries:
                try:
                    success = func() if func else False
                except Exception:
                    success = False
                self.source_attempt.emit(source, attempt + 1, success)
                if success:
                    break
                attempt += 1
                if attempt <= self.max_retries and self.retry_delay > 0:
                    time.sleep(self.retry_delay)
        self.all_completed.emit()

class ScrapingStatusWidget(QWidget):
    def __init__(self, sources, max_retries=3):
        super().__init__()
        self.setFixedSize(260, 220)
        self.setWindowTitle("Scraping Status")

        # Transparent floating window
        self.setAttribute(Qt.WA_TranslucentBackground, True)
        self.setWindowFlags(Qt.FramelessWindowHint | Qt.WindowStaysOnTopHint | Qt.Tool)

        # More transparent background panel
        self.bg = QFrame(self)
        self.bg.setStyleSheet("background-color: rgba(0, 0, 0, 100); border-radius: 12px;")
        self.bg.setGeometry(0, 0, self.width(), self.height())

        # Layout inside panel
        layout = QVBoxLayout(self.bg)
        layout.setContentsMargins(12, 12, 12, 12)

        # Title
        self.label = QLabel("Scraping Sources", self)
        self.label.setStyleSheet("color: white; font-weight: bold; font-size: 16px; background-color : transparent;")
        layout.addWidget(self.label)

        # Checkboxes
        self.checkboxes = {}
        self.attempts = {}
        self.max_retries = max_retries
        for src in sources:
            cb = QCheckBox(src)
            cb.setStyleSheet("color: white; font-size: 14px; background-color: transparent;")
            cb.setEnabled(False)
            self.checkboxes[src] = cb
            self.attempts[src] = 0
            layout.addWidget(cb)

        # Position bottom-left
        screen_geometry = QApplication.primaryScreen().availableGeometry()
        x = 20
        y = screen_geometry.height() - self.height() - 20
        self.move(x, y)

    def mark_source_attempt(self, source: str, attempt: int, success: bool):
        """Update checkbox state when a source finishes an attempt"""
        if source in self.checkboxes:
            cb = self.checkboxes[source]
            self.attempts[source] = attempt
            label = f"{source} (Attempt {attempt}/{self.max_retries+1})"

            if success:
                cb.setChecked(True)
                cb.setText(f"{label} ✓ Success")
                cb.setStyleSheet("color: violet; font-weight: bold; font-size: 14px; background-color: transparent;")
            else:
                cb.setChecked(False)
                if attempt > self.max_retries:
                    cb.setText(f"{label} ✗ Failed")
                    cb.setStyleSheet("color: red; font-weight: bold; font-size: 14px; background-color: transparent;")
                else:
                    cb.setText(f"{label} ... retrying")
                    cb.setStyleSheet("color: orange; font-size: 14px; background-color: transparent;")

        # If all are successful, quit
        if all(cb.isChecked() for cb in self.checkboxes.values()):
            QTimer.singleShot(1000, self.quit_app)

    def quit_app(self):
        self.close()
        QApplication.quit()

def main():
    app = QApplication(sys.argv)
    sources = ["NIST", "eSanté", "Cisco", "NCA", "GitHub", "CERT-FR"]
    max_retries = 3
    widget = ScrapingStatusWidget(sources, max_retries=max_retries)
    widget.show()
    worker = ExtractionWorker(sources, max_retries=max_retries, retry_delay=15)
    worker.source_attempt.connect(widget.mark_source_attempt)
    worker.all_completed.connect(widget.quit_app)
    worker.start()
    sys.exit(app.exec())

if __name__ == "__main__":
    main()
