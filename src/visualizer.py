import matplotlib.pyplot as plt
import matplotlib.ticker as mtick
import numpy as np

from typing import List
from src.models import urlRecord
from collections import Counter

plt.style.use('dark_background')
color_pal = ["#84a4b4", "#ff8383", "#96E8BC", "#ffecb8", "#6061B6"]
th_pal = ["#10B981", "#0EA5E9", "#84CC16", "#F59E0B", "#F97316", "#EF4444", "#454545", "#FFFFFF", "#4AB8E8"]
th_lev = ["SAFE", "MINIMAL", "LOW", "MODERATE", "HIGH", "CRITICAL", "INVALID", "UNSCORED", "OFFICIAL"]
font_settings={
    "family": "Comic Sans MS"
}
settings={
    "axes.titlesize": 13,
    "toolbar": "None"
}
plt.rc('font', **font_settings)
plt.rcParams.update(**settings)


def is_valid(record: urlRecord):
    if record.is_valid:
        return True
    return False

def gen_plot(records: List[urlRecord] = []):
    valid = [r for r in records if is_valid(r)]

    fig, ax = plt.subplots(2,3,layout='constrained', figsize=(12, 8))
    fig.suptitle("Phishing Analyzing Visualizer", fontsize=20, family="Montserrat")

    fig.get_layout_engine().set(w_pad=0.1, h_pad=0.1, wspace=0.1, hspace=0.1)
    fig.canvas.manager.set_window_title("Phishing Analyzer Distribution Charts")

    fig.set_facecolor("#232323")

    for i in fig.axes:
        i.set_facecolor("#232323")

    #Plot 1 - Risk Scores
    scores = [rec.r_score for rec in records]
    s_inte = np.arange(0, 101, 5)

    pl1 = ax[0,0]
    pl1.set_title("Distribution Of Risk Scores")
    pl1.hist(scores, bins=s_inte, edgecolor="white", color=color_pal[0])
    pl1.set_xlim(-2,102) 
    pl1.set_ylim(0)
    pl1.set_xlabel("Risk Score (0 - 100)")
    pl1.set_ylabel("Number Of URLs")
    pl1.grid(axis = 'y', alpha=0.3)
    pl1.set_axisbelow(True)

    #Plot 2 - URLs Length
    url_length = np.array([len(rec.url) for rec in valid])
    length_limit = np.percentile(url_length, 99)

    pl2 = ax[0,1]
    pl2.set_title("URL Length Distribution")
    pl2.hist(url_length[url_length <= length_limit], bins=50, edgecolor="white", color=color_pal[1])
    pl2.set_xlim(0,252)
    pl2.set_ylim(0)
    pl2.set_xlabel("URL Length (Characters)")
    pl2.set_ylabel("Number Of URLs")
    pl2.grid(axis = 'y', alpha=0.3)
    pl2.set_axisbelow(True)

    #Plot 3 - Top-Level Domain
    tld_data=[rec.tld for rec in valid]
    c_tld = Counter(tld_data).most_common(10)
    tld, t_val = zip(*c_tld) if c_tld else ([], [])

    pl3 = ax[1,0]
    bar3=pl3.barh(tld, t_val, color=color_pal[3], edgecolor="white")
    pl3.bar_label(bar3, label_type="edge") 
    pl3.set_title("Most Common Top-Level Domains (Top 10)")
    pl3.set_xlabel("Number Of URLs")
    pl3.set_ylabel("Domain Name")
    pl3.yaxis.set_inverted(True)
    pl3.grid(axis = 'x', alpha=0.3)
    pl3.set_axisbelow(True)

    #Plot 4 - Rules Triggered
    flags_data = []
    for rec in valid:
        for rule in rec.flags:
            flags_data.append(rule)
            
    c_flag = Counter(flags_data).most_common()
    flags, v_flag = zip(*c_flag) if c_flag else ([], [])

    pl4 = ax[1,1]
    bar4=pl4.barh(flags, v_flag, color=color_pal[2], edgecolor="white")
    pl4.bar_label(bar4, label_type="edge")
    pl4.set_xlabel("Count")
    pl4.set_ylabel("Times Triggered")
    pl4.set_title("Frequency Of Triggered Scoring Rules")
    pl4.yaxis.set_inverted(True)
    pl4.grid(axis = 'x', alpha=0.3)
    pl4.set_axisbelow(True)

    #Plot 5 - Threat Level
    th_data = [rec.r_level for rec in records]
    th_count = Counter(th_data)
    th_val = [th_count.get(r, 0) for r in th_lev]

    pl5 = ax[0,2]
    pl5.bar(th_lev, th_val, color=th_pal, edgecolor="white")
    pl5.set_title("Threat Level Distribution")
    pl5.tick_params(axis="x", rotation=45)
    pl5.set_ylim(0)
    pl5.grid(axis = 'y', alpha=0.3)
    pl5.set_axisbelow(True)

    # Plot 6 - Valid/Invalid URLs
    va_lab = ["VALID", "INVALID"]
    va_data = ["VALID" if rec.is_valid else "INVALID" for rec in records]
    c_va = Counter(va_data)
    v_va = [c_va[lab] for lab in va_lab]

    pl6 = ax[1, 2]
    pl6.barh(va_lab, v_va, color=color_pal[4], edgecolor="white")
    pl6.set_xlabel("Count")
    pl6.set_title("Valid / Invalid URLs")
    pl6.yaxis.set_inverted(True)
    pl6.grid(axis="x", alpha=0.3)
    pl6.set_axisbelow(True)

    plt.show()