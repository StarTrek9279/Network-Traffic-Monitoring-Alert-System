from rule_manager import HighPacketRateRule, HighBandwidthRule, SuspiciousPortRule

class AlertEngine:
    def __init__(self,db_manager):
        self.db=db_manager
        self.rules=[]

    def rule_register(self, rule):
        self.rules.append(rule)

    def evaluate_rule(self,shared_dict, mode):
        if not shared_dict:
            return          
        required_keys=["timestamp","src_ip","dst_ip","protocol"]
        for key in required_keys:
            if key not in shared_dict:
                return
        for rule in self.rules:
            if not rule.enabled:
                continue
            if rule.evaluation_mode != mode:
                continue
            result_dict=rule.evaluate_dict(shared_dict)
            if result_dict:
                 self.db.insert_alerts(shared_dict.get("timestamp"),
                                       rule.rule_name,
                                       rule.severity.value,
                                       None,
                                       None,
                                       None,
                                       result_dict.get("metric_value"),
                                       result_dict.get("threshold"),
                                       result_dict.get("description")
                                      )