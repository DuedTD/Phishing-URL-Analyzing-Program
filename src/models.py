from dataclasses import dataclass, field
from typing import Any, Dict, List

@dataclass
class urlRecord:
    id: str
    url: str
    host_name: str = ""
    tld: str = ""
    is_valid: bool = True
    is_online: bool = True
    
    error_message: str = ""
    feats: Dict[str, Any] = field(default_factory=dict)
    r_score: int = 0
    r_level: str = "UNSCORED"
    r_perc: float = 0.0

    off_host: bool=False

    flags: List[str] = field(default_factory=list)
    

    def to_csv(self) -> Dict[str, Any]:
        base = {
            "phish_id": self.id,
            "url": self.url,
            "normalized_hostname": self.host_name,
            "top_level_domain": self.tld,
            "is_valid": self.is_valid,
            "is_online": self.is_online,
            "flags": " - ".join(self.flags),
            "risk_level": self.r_level,
            "is_official": self.off_host,
            "risk_percentage": self.r_perc,
            "error": self.error_message,
        }
        base.update(self.feats)
        return base

class riskRule:
    def __init__(self, rule_dict: Dict[str, Any]):
        self.id: str = rule_dict["id"]
        self.feature: str = rule_dict["feature"]
        self.operator: str = rule_dict["operator"]
        self.threshold: str = rule_dict["threshold"]
        self.weight: int = int(rule_dict["weight"])
        self.exp: str = rule_dict["exp"]

    def eval(self, feats: Dict[str,Any]) -> bool:
        if self.feature not in feats: return False

        val = feats[self.feature]
        match(self.operator):
            case ">":
                return val > self.threshold
            case "==":
                return val == self.threshold
            case ">=":
                return val >= self.threshold

class riskScorer:
    def __init__(self, cfg: Dict[str, Any]):
        self.max_score: int = cfg.get("max_score", 100)
        self.rules: List[riskRule] = [
            riskRule(r) for r in cfg.get("rules", [])
        ]
        self.levels: List[Dict[str, Any]] = sorted(
            cfg.get("levels", []),
            key=lambda lvl: lvl["min_score"],
        )

    def classify(self, record:urlRecord) -> str:
        result = "UNSCORED"
        for thres in self.levels:
            if(record.r_score >= thres["min_score"]):
                result = thres["label"]
            else: break
        return result

    def score(self, record:urlRecord):
        if not record.is_valid:
            record.flags = []
            record.r_score = 0
            record.r_level = "INVALID"
            return
        
        if record.off_host:
            record.flags = []
            record.r_score = 0
            record.r_level = "OFFICIAL"
            #print(record.url)
            return

        total = 0
        flags = []

        for rule in self.rules:
            if(rule.eval(record.feats)):
                total += rule.weight
                flags.append(f"{rule.feature}(+{rule.weight})")


        record.r_score = min(total,self.max_score)
        record.flags = flags
        record.r_level = self.classify(record=record)
        record.r_perc = round(record.r_score / self.max_score * 100, 2) 
        #print(round(record.r_score / self.max_score * 100, 2) )