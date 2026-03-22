from basic_rule import BasicRule,Severity

class HighPacketRateRule(BasicRule):
    def evaluate_dict(self, shared_dict):
        timestamp=shared_dict.get("timestamp")
        packet_rate=shared_dict.get("packet_rate")
        if (timestamp is None) or (packet_rate is None):
            return None
        
        if not self.enabled:
            return None
        
        if packet_rate <= self.threshold:
            return None
        
        if timestamp-self.last_trigger_time < self.cooldown_seconds:
            return None
        
        self.last_trigger_time = timestamp
        alert_dict={"metric_value": packet_rate,
                    "threshold": self.threshold,
                    "description": f"High Packet Rate Detected, {packet_rate:.2f} exceeds {self.threshold:.2f}"}
        return alert_dict

class HighBandwidthRule(BasicRule):
    def evaluate_dict(self, shared_dict):
        timestamp=shared_dict.get("timestamp")
        bandwidth_rate=shared_dict.get("bandwidth_rate")
        if (timestamp is None) or (bandwidth_rate is None):
            return None
        
        if not self.enabled:
            return None
        
        if bandwidth_rate <= self.threshold:
            return None
        
        if timestamp-self.last_trigger_time < self.cooldown_seconds:
            return None
        
        self.last_trigger_time = timestamp
        alert_dict={"metric_value": bandwidth_rate,
                    "threshold": self.threshold,
                    "description": f"High Bandwidth Detected, {bandwidth_rate:.2f} exceeds {self.threshold:.2f}"}
        return alert_dict
    
class SuspiciousPortRule(BasicRule):
    def evaluate_dict(self, shared_dict):
        timestamp=shared_dict.get("timestamp")
        dst_port=shared_dict.get("dst_port")
        if not self.enabled:
            return None
        
        if (timestamp is None) or (dst_port is None):
            return None
        
        if dst_port not in self.threshold:
            return None

        if timestamp-self.last_trigger_time < self.cooldown_seconds:
            return None
        
        self.last_trigger_time = timestamp
        alert_dict={"metric_value": dst_port,
                    "threshold": self.threshold,
                    "description": f"Suspicious Port Detected, {dst_port} comes under {self.threshold}"}
        return alert_dict



