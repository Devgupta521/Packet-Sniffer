import sys
from PySide6.QtWidgets import QApplication
from packet_tracer.ui import MainWindow

def main():
    app = QApplication(sys.argv)
    app.setApplicationName("RD CYBERFORGE Packet Sniffer & Tracer")
    window = MainWindow()
    window.show()
    sys.exit(app.exec())

if __name__ == "__main__":
    main()
