import sys
from PyQt5.QtWidgets import QApplication
from src.parser import *
from src.models import riskScorer
from app import MainWindow


if __name__ == "__main__":
    CONFIG_PATH = Path("config/rules.json")
    app = QApplication(sys.argv)
    window = MainWindow(CONFIG_PATH)
    window.show()
    sys.exit(app.exec_())