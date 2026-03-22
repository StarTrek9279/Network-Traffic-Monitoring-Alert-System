import argparse
from config_loader import load_config
from maindatabase import DatabaseManager
from alert_engine import AlertEngine
from kernel_filtering import TrafficAnalyser, CaptureDriver
from scapy.all import get_if_addr , show_interfaces #type:ignore
import logging

from rule_loader import load_rules

def parse_args():
    parser = argparse.ArgumentParser(description="Network Monitoring System")

    parser.add_argument(
        "--config",
        type=str,
        default="config.json",
        help="Path to config file"
    )
    parser.add_argument(
        "--ifname",
        type=str,
        default='Wi-Fi',
        help="Interface name (Wi-Fi, CloudflareWARP, eth0 etc.... ) "
    )
    parser.add_argument(
        "--filter",
        type=str,
        default='tcp',
        help="Protocol to filter (ex : tcp , udp, icmp etc....)"
    )

    return parser.parse_args()

def main():
    logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

    print("Starting Monitoring System...\n")

    cli_args=parse_args()
    config=load_config(cli_args.config)

    ifname=cli_args.ifname.strip()

    user_filter=cli_args.filter.strip()

    paths=config.get("paths",{})

    db=DatabaseManager(paths)
    # db=DatabaseManager()
    ae=AlertEngine(db)
    analyser=TrafficAnalyser(get_if_addr(ifname),db,ae)
    load_rules(ae,config)

    driver=CaptureDriver(ifname, user_filter)
    try:
        driver.startDriver(analyser.processInput)
    except Exception as e:
        print(f"Error : {e}")
    finally:
        analyser.endTime()
        analyser.flush_flow_on_exit()
        analyser.getreport()
        db.close_database()

if __name__=="__main__":
    main()
