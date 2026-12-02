import os
import csv

from PyQt5.QtWidgets import (QMainWindow, QLabel, 
                            QWidget, QHBoxLayout, QVBoxLayout,
                            QLineEdit, QPushButton, QSplitter, QTextEdit,
                            QTableWidget, QHeaderView, QProgressBar, QStackedWidget,
                            QFileDialog, QTableWidgetItem
                            )
from PyQt5.QtCore import Qt

from src.parser import *
from src.models import riskScorer, urlRecord
from src.visualizer import gen_plot



class MainWindow(QMainWindow):
    def __init__(self, cfg):
        super().__init__()
        self.recordData = {}
        self.resize(1000,800)
        rules_data = load_rules(cfg)
        setUp(rules_data)
        self.risk_Scorer = riskScorer(rules_data)
        self.initUI()

    def initUI(self):
        central = QWidget()
        self.setCentralWidget(central)
        self.main_lay = QVBoxLayout(central)
        self.main_lay.setSpacing(10)

        title = QLabel("Phishing URL Risk Analyzer")
        title.setAlignment(Qt.AlignCenter)
        title.setStyleSheet("font-size:30px; font-weight:bold; padding: 10px")
        self.main_lay.addWidget(title)

        input_lab = QLabel("Enter an URL or CSV Path:")
        input_lab.setStyleSheet("font-size: 20px")

        input_row = QHBoxLayout()
        self.path = QLineEdit()
        self.path.setPlaceholderText("https://example.com or C:/path/to/verified_online.csv")
        self.browse = QPushButton("Browse...")
        self.browse.clicked.connect(lambda: self.openDialog())

        self.run_ana = QPushButton("Run Analyzer")
        self.run_ana.clicked.connect(lambda: self.run_analyzer(self.path.text().strip()))

        input_row.addWidget(self.path, stretch=1)
        input_row.addWidget(self.browse)
        input_row.addWidget(self.run_ana)

        self.main_lay.addWidget(input_lab)
        self.main_lay.addLayout(input_row)

        log = QWidget()
        log_lay = QVBoxLayout(log)
        log_lay.setContentsMargins(0,0,0,0)
        log_lay.addWidget(QLabel("Log:"))
        self.log_box = QTextEdit()
        self.log_box.setReadOnly(True)
        log_lay.addWidget(self.log_box)

        res = QWidget()
        res_lay = QVBoxLayout(res)
        res_lay.setContentsMargins(0,0,0,0)
        res_lay.addWidget(QLabel("Result: "))

        self.res_table = QTableWidget(0,5)
        self.res_table.setHorizontalHeaderLabels(["URL","Score", "Risk Score", "Features", "Phish ID"])
        self.res_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.res_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.res_table.setEditTriggers(QTableWidget.NoEditTriggers)
        res_lay.addWidget(self.res_table)

        splitter = QSplitter(Qt.Horizontal)
        splitter.addWidget(log)
        splitter.addWidget(res)
        splitter.setSizes([200,800])
        self.main_lay.addWidget(splitter, stretch=1)

        self.prog_bar = QProgressBar()
        self.prog_bar.setValue(0)
        self.main_lay.addWidget(self.prog_bar)

        page1wid = QWidget()
        page1 = QHBoxLayout(page1wid)
        self.p1save = QPushButton("Save Result")
        self.p1save.clicked.connect(lambda: self.saveN())
        page1.addWidget(self.p1save)

        page2wid = QWidget()
        page2 = QHBoxLayout(page2wid)
        self.p2save = QPushButton("Save Result")
        self.p2save.clicked.connect(lambda: self.saveN())
        self.show_vis = QPushButton("Show Visualizer")
        self.show_vis.clicked.connect(lambda: self.visual())
        self.p2save_c = QPushButton("Save Chosen Result")
        self.p2save_c.clicked.connect(lambda: self.saveC())
        page2.addWidget(self.p2save)
        page2.addWidget(self.p2save_c)
        page2.addWidget(self.show_vis)
        

        self.saveopt = QStackedWidget()
        self.saveopt.addWidget(page1wid)
        self.saveopt.addWidget(page2wid)

        self.main_lay.addWidget(self.saveopt)

    def openDialog(self):
        file_path, _ = QFileDialog.getOpenFileName(
            self, "Select CSV File", "", "CSV Files (*.csv);;All Files (*)"
        )
        if file_path:
            self.path.setText(file_path)

    def log(self, mess):
        self.log_box.append(mess)

    def printSave(self, record):
        #print(record)
        save_path, _ = QFileDialog.getSaveFileName(
            self, "Select Save Directory", "" ,"Text Files (*.txt);;All Files (*)"
        )
        if save_path:
            #print(save_path)
            with open(save_path, "w", encoding="utf-8-sig") as file:
                file.write("--------| PHISHING ANALYZING REPORT |--------\n")
                file.write("Index | URL | Score (Percentage) | Risk Level | Features | Phish ID\n")
                for idx, i in enumerate(record):
                    data = record[i].to_csv()
                    row = [ str(idx),
                            data["url"],
                            f"{record[i].r_score}/100({data["risk_percentage"]}%)",
                            data["risk_level"],
                            f"[{data["flags"]}]" if data["flags"] else "None",
                            f"{data["phish_id"]}\n"
                        ]
                    #print(idx, i)
                    file.write(" | ".join(row))

    def saveN(self):
        self.printSave(self.recordData)

    def saveC(self):
        chosenItems = {}
        for i in self.res_table.selectionModel().selectedRows():
            phish_id = i.siblingAtColumn(4).data()
            chosenItems[phish_id] = self.recordData[phish_id]

        if chosenItems:
            #print(chosenItems)
            self.printSave(chosenItems)

    def visual(self):
        gen_plot([self.recordData[pid] for pid in self.recordData])
        
    def add_Result(self, record:urlRecord):
        data = record.to_csv()
        row = self.res_table.rowCount()
        self.res_table.insertRow(row)
        
        self.res_table.setItem(row, 0, QTableWidgetItem(data["url"]))
        self.res_table.setItem(row, 1, QTableWidgetItem(f"{record.r_score}/100"))
        self.res_table.setItem(row, 2, QTableWidgetItem(f"{data["risk_level"]} ({data["risk_percentage"]})%"))
        self.res_table.setItem(row, 3, QTableWidgetItem(data["flags"]))
        self.res_table.setItem(row, 4, QTableWidgetItem(data["phish_id"]))

    def run_analyzer(self, file_path) -> None: 
        if not file_path: return

        #print(file_path)
        self.recordData = {}

        if os.path.exists(file_path):
            with open(file_path, "r", encoding="utf-8-sig", newline="") as csvfile:
                reader = csv.DictReader(csvfile)
                for id, data in enumerate(reader):
                    try:
                        self.log(f"[INFO] Analyzing: {data["phish_id"]}")
                        record = par_and_ext(id=data["phish_id"], raw_url=data["url"])
                        self.risk_Scorer.score(record)
                        self.recordData[data["phish_id"]] = record
                    except Exception as exc:
                        self.log(f"[WARN] Error Row:{id} {exc}")
        else:
            try:
                self.log(f"[INFO] Analyzing Single URL: {file_path}")
                record = par_and_ext(raw_url=file_path, id="1")
                self.risk_Scorer.score(record)
                self.recordData["1"] = record
            except Exception as exc:
                self.log(f"[WARN] Error: {exc}")

        self.res_table.setRowCount(0)
        self.prog_bar.setValue(0)

        for idx, pid in enumerate(self.recordData, start=1):
            #print(record)
            self.add_Result(record=self.recordData[pid])
            self.prog_bar.setValue(id//len(self.recordData))        
        
        self.prog_bar.setValue(100)
        self.log("[DONE] Complete Analyzing. \n -----------------")

        self.saveopt.setCurrentIndex(0 if self.res_table.rowCount() <= 1 else 1)