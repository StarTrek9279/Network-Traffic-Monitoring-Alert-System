from abc import ABC, abstractmethod
from enum import Enum
from typing import Optional, Dict

class Severity(Enum):
    INFO="INFO"
    LOW="LOW"
    MEDIUM="MEDIUM"
    HIGH="HIGH"
    CRITICAL="CRITICAL"

class BasicRule(ABC):
    def __init__(self,rule_name:str, 
                 severity:Severity, 
                 threshold, 
                 cooldown_time:int, 
                 enabled:bool=True,
                 evaluation_mode="window"):
        self.rule_name=rule_name
        self.severity=severity
        self.threshold=threshold
        self.cooldown_seconds=cooldown_time
        self.enabled=enabled
        self.last_trigger_time = 0.0
        self.evaluation_mode=evaluation_mode
        
    @abstractmethod
    def evaluate_dict(self, shared_dict:dict): #returns dictionary or none
        
        pass
    