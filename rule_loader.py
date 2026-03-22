from rule_manager import *
from basic_rule import Severity

def load_rules(alert_engine,config):

    # high packet rate rule configuration and loading 
    # hpr_config=config["rules"]["high_packet_rate"]
    hpr_config=config.get("rules", {}).get("high_packet_rate", {})
    rule = HighPacketRateRule(
        rule_name="High Packet Rate",
        severity=Severity.HIGH,
        threshold=hpr_config["threshold"],
        cooldown_time=hpr_config["cooldown"],
        enabled=hpr_config.get("enabled", True),
        evaluation_mode="window",

    )
    alert_engine.rule_register(rule)

    # high bandwidth rule configuration and loading 

    # hbr_config=config["rules"]["high_bandwidth"]
    hbr_config=config.get("rules",{}).get("high_bandwidth",{})
    rule = HighBandwidthRule(
        rule_name="High Bandwidth",
        severity=Severity.HIGH,
        threshold=hbr_config["threshold"],
        cooldown_time=hbr_config["cooldown"],
        enabled=hbr_config.get("enabled", True),
        evaluation_mode="window"
    )
    alert_engine.rule_register(rule)

    # suspicious port rule configuration and loading 
    # suspicious_config=config["rules"]["suspicious_ports"]
    suspicious_config=config.get("rules",{}).get("suspicious_ports",{})
    rule = SuspiciousPortRule(
        rule_name= "Suspicious Port",
        severity=Severity.HIGH,
        threshold=set(suspicious_config["ports"]),
        cooldown_time=15,
        enabled=suspicious_config.get("enabled", True),
        evaluation_mode="packet"
    )
    alert_engine.rule_register(rule)