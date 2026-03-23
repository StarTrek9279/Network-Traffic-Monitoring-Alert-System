from scapy.all import sniff,UDP, TCP, IP, ICMP,get_if_addr, show_interfaces #type: ignore
from collections import Counter, deque
import time


class TrafficAnalyser:

    def __init__(self,hostip, db_manager, alert_engine_manager):
        self.db=db_manager
        self.protocol_counter=Counter()
        self.ae_man=alert_engine_manager
        #source ip
        self.ip_source_dict=Counter()
        self.host_port=Counter()
        #destination ip & port tracking
        self.ip_destination_dict=Counter()
        self.remote_port=Counter()

        # rate counter 
        self.max_rate=0
        self.current_time=0
        self.sliding_window_rate=deque() 
        self.queue_window=4# can be user defined later on
        # size rate ( byte rate )
        self.sliding_window_size=0
        self.max_bandwidth=0
        self.total_outbound_size=0
        self.total_inbound_size=0
        self.total_loopback_size=0

        #Start and end timer
        self.starting_time=time.time()
        self.ending_time=0

        #packet related attributes
        self.packet_count=0
        self.total_size=0
        self.inbound_pkt=0
        self.outbound_pkt=0
        self.loopback_pkt=0

        self.proto="NULL"

        self.packet_flow={}  
        # dictionary with 5-tuple key (src_ip, src_port, dst_ip, dst_port, protocol) -> (first_connection_time, last_connection_time, packet_count, size)

        self.host_ip=hostip

        # flow related
        self.flow_timeout=30
        self.last_flow_check=time.time()
        self.to_delete_packetflow=[]

        #alert & rule related
        self.shared_dictionary={}
        self.last_eval_time=time.time()

        self.last_status_print = time.time()
        self.status_interval = 1  # seconds

        self.max_flows = 50000  




    def processInput(self,packet):
        if not packet.haslayer(IP):
            return
        if packet.haslayer(TCP):
            self.portDetermination(packet,TCP)
            self.protocol_counter["TCP"]+=1
            self.proto="TCP"
            src_port=packet[TCP].sport
            dst_port=packet[TCP].dport
        elif packet.haslayer(UDP):
            self.portDetermination(packet,UDP)
            self.protocol_counter["UDP"]+=1
            self.proto="UDP"
            src_port=packet[UDP].sport
            dst_port=packet[UDP].dport
        elif packet.haslayer(ICMP):
            self.protocol_counter["ICMP"]+=1
            self.proto="ICMP"
            src_port=None
            dst_port=None
        else:
            self.protocol_counter["Others"]+=1
            self.proto="Others"
            src_port=None
            dst_port=None

        if ((packet[IP].src==packet[IP].dst) and (packet[IP].src==self.host_ip)) or (packet[IP].src=="127.0.0.1" and packet[IP].dst=="127.0.0.1"):
            self.direction="LOOPBACK"
            self.loopback_pkt+=1
            self.total_loopback_size+=len(packet)
        elif packet[IP].src==self.host_ip:
            self.direction="OUTBOUND"
            self.outbound_pkt+=1
            self.total_outbound_size+=len(packet)
        elif packet[IP].dst==self.host_ip:
            self.direction="INBOUND"
            self.inbound_pkt+=1
            self.total_inbound_size+=len(packet)
        
        self.total_size+=len(packet) #calculating the total size of packets captured
        self.packet_count+=1 # no of packets

        self.current_time=time.time()
        self.sliding_window_size+=len(packet)
        self.sliding_window_rate.append((self.current_time,len(packet)))

        # window_updation_flag=False
        while self.sliding_window_rate and self.sliding_window_rate[0][0]<self.current_time-self.queue_window:
            self.sliding_window_size-=self.sliding_window_rate[0][1]
            self.sliding_window_rate.popleft() 
            # window_updation_flag=True
        
        # if window_updation_flag:
            # self.ae_man.evaluate_rule(self.shared_dictionary,"window")

        current_rate_bandwidth=self.returnPacket_Rate_Bandwidth()


        # adding packets to dictionary with count
        self.ip_source_dict[packet[IP].src]+=1
        self.ip_destination_dict[packet[IP].dst]+=1

        # database insertion 
        if self.proto in ("TCP", "UDP"):
            self.db.insert_packet(self.current_time, 
                                  packet[IP].src, 
                                  packet[IP].dst,self.proto,
                                  len(packet),
                                  self.packet_direction(packet[IP].src,packet[IP].dst),
                                  packet[self.proto].sport,
                                  packet[self.proto].dport)  
            
            
            # defining and adding packets to the flow 
            # dictionary with 5-tuple key (src_ip, src_port, dst_ip, dst_port, protocol) -> (first_connection_time, last_connection_time, packet_count, size)
            tuple_5_key=(packet[IP].src,packet[self.proto].sport,packet[IP].dst,packet[self.proto].dport, self.proto)
            if tuple_5_key in self.packet_flow:
                self.packet_flow[tuple_5_key]["end_time"]=self.current_time
                self.packet_flow[tuple_5_key]["packet_count"]+=1
                self.packet_flow[tuple_5_key]["byte_count"]+=len(packet)
            else: 
                self.packet_flow[tuple_5_key]={"start_time":self.current_time, 
                                               "end_time":self.current_time,
                                               "packet_count":1,
                                               "byte_count":len(packet)}


        else: 
            self.db.insert_packet(self.current_time, 
                                  packet[IP].src, 
                                  packet[IP].dst,self.proto,
                                  len(packet),
                                  self.packet_direction(packet[IP].src,packet[IP].dst),
                                  None,None)
        
        if len(self.packet_flow) > self.max_flows:
            oldest_keys = sorted(
                self.packet_flow.items(),
                key=lambda x: x[1]["end_time"]
            )[:1000]
            for key, _ in oldest_keys:

                del self.packet_flow[key]
        # flow time_out check+delete 
        if self.current_time-self.last_flow_check>=1:
            for key,value in self.packet_flow.items():
                if self.current_time-self.packet_flow[key]["end_time"] > self.flow_timeout:
                    self.db.insert_flows(key[0], key[1], key[2],
                                         key[3],key[4],
                                         value["start_time"],value["end_time"],
                                         value["end_time"]-value["start_time"],
                                         value["packet_count"],
                                         value["byte_count"])
                    self.to_delete_packetflow.append(key)
            self.last_flow_check=self.current_time
            # dictionary with 5-tuple key (src_ip, src_port, dst_ip, dst_port, protocol) -> (first_connection_time, last_connection_time, packet_count, size)
            for item in self.to_delete_packetflow:
                del self.packet_flow[item]
            self.to_delete_packetflow=[]
        
        self.shared_dictionary={
            "timestamp":self.current_time,
            "packet_rate":current_rate_bandwidth[0],
            "bandwidth_rate":current_rate_bandwidth[1],
            "protocol":self.proto,
            "direction":self.packet_direction(packet[IP].src,packet[IP].dst),
            "src_ip":packet[IP].src,
            "dst_ip":packet[IP].dst,
            "src_port":src_port,
            "dst_port":dst_port
        }

        # call alert engine here with shared dict
        self.ae_man.evaluate_rule(self.shared_dictionary,"packet") 

        if self.current_time-self.last_eval_time >=1:
            self.ae_man.evaluate_rule(self.shared_dictionary,"window") 
            self.last_eval_time=self.current_time

        # counter the sliding window deque
        if len(self.sliding_window_rate) > 100000:
            self.sliding_window_rate.popleft()

        del packet

    def flush_flow_on_exit(self):
            for key,value in self.packet_flow.items():
                self.db.insert_flows(key[0], key[1], key[2],
                                      key[3],key[4],
                                     value["start_time"],value["end_time"],
                                     value["end_time"]-value["start_time"],
                                     value["packet_count"],
                                     value["byte_count"])
            self.packet_flow.clear()


    def returnPacket_Rate_Bandwidth(self):
        packet_rate=len(self.sliding_window_rate)/self.queue_window
        packet_bandwidth=self.sliding_window_size/self.queue_window
        # print("averaging rate : ",packet_rate,"pkt/sec averaging bandwidth ; ",packet_bandwidth,"bytes/sec",end="\r")
        current_time = time.time()

        if current_time - self.last_status_print >= self.status_interval:
            print(
                f"[LIVE] pkts={self.packet_count} | "
                f"in={self.inbound_pkt} out={self.outbound_pkt} | "
                f"rate={packet_rate:.1f} pkt/s | "
                f"bw={packet_bandwidth/1024:.1f} KB/s | ",
                f"time elapsed={(self.current_time-self.starting_time):.1f} s",
                end="\r", flush =True
            )
            self.last_status_print = current_time
        if packet_rate > self.max_rate:
            self.max_rate=packet_rate    
        if packet_bandwidth > self.max_bandwidth:
            self.max_bandwidth=packet_bandwidth # not exatly max its a 4 second average
        return_arr=[packet_rate,packet_bandwidth]
        return return_arr


    def portDetermination(self,packet,prot_class):
        if packet[IP].src==self.host_ip:
            self.remote_port[packet[prot_class].dport]+=1
        elif packet[IP].dst==self.host_ip:
            self.host_port[packet[prot_class].sport]+=1
        else: return
    
    def packet_direction(self,src,dst):
        if ((src==dst) and (src==self.host_ip)) or (src=="127.0.0.1" and dst=="127.0.0.1"):
            return "LOOPBACK"
        elif src==self.host_ip:
            return "OUTBOUND"
        elif dst==self.host_ip:
            return "INBOUND"
        else: return "OTHERS"
            
    
    
    def getreport(self):

        total_packets = self.packet_count
        total_time = round(self.ending_time - self.starting_time, 2)
        sum_packet = self.loopback_pkt + self.inbound_pkt + self.outbound_pkt

        if sum_packet <= 0:
            return

        if total_packets == 0:
            print("Invalid packet count.")
            return

        if total_time <= 0:
            print("Invalid monitoring time.")
            return

        avg_pkt_size = round(self.total_size / total_packets, 2)
        pkt_rate = round(total_packets / total_time, 2)

        print("\n" + "=" * 60)
        print(f"{'NETWORK TRAFFIC REPORT':^60}")
        print("=" * 60)

        print(f"{'Total Packets':30}: {total_packets}")
        print(f"{'Monitoring Time':30}: {total_time} sec")
        print(f"{'Avg Packet Size':30}: {avg_pkt_size} bytes")
        print(f"{'Avg Packets/sec':30}: {pkt_rate}")
        print(f"{'Max Packet Rate':30}: {self.max_rate} pkt/sec")
        print(f"{'Max Bandwidth':30}: {round(self.max_bandwidth,2)} bytes/sec")

        print("\n" + "-" * 60)
        print(f"{'PROTOCOL DISTRIBUTION':^60}")
        print("-" * 60)

        sorted_protocols = sorted(self.protocol_counter.items(),
                                key=lambda x: x[1],
                                reverse=True)

        print(f"{'Protocol':20}{'Packets':15}{'Percent'}")
        print("-" * 60)

        for proto, count in sorted_protocols:
            percent = round((count * 100) / total_packets, 2)
            print(f"{proto:20}{count:<15}{percent}%")

        print("\n" + "-" * 60)
        print(f"{'TRAFFIC DIRECTION':^60}")
        print("-" * 60)

        inbound_percent = round((self.inbound_pkt / sum_packet) * 100, 2)
        outbound_percent = round((self.outbound_pkt / sum_packet) * 100, 2)
        loopback_percent = round((self.loopback_pkt / sum_packet) * 100, 2)

        print(f"{'Type':20}{'Packets':15}{'Percent'}")
        print("-" * 60)

        print(f"{'Inbound':20}{self.inbound_pkt:<15}{inbound_percent}%")
        print(f"{'Outbound':20}{self.outbound_pkt:<15}{outbound_percent}%")
        print(f"{'Loopback':20}{self.loopback_pkt:<15}{loopback_percent}%")

        print("\n" + "-" * 60)
        print(f"{'SIZE DISTRIBUTION':^60}")
        print("-" * 60)

        inbound_size_percent = round((self.total_inbound_size / self.total_size) * 100, 2)
        outbound_size_percent = round((self.total_outbound_size / self.total_size) * 100, 2)
        loopback_size_percent = round((self.total_loopback_size / self.total_size) * 100, 2)

        print(f"{'Inbound Size %':30}: {inbound_size_percent}%")
        print(f"{'Outbound Size %':30}: {outbound_size_percent}%")
        print(f"{'Loopback Size %':30}: {loopback_size_percent}%")

        print("\n" + "-" * 60)
        print(f"{'TOP IP ADDRESSES':^60}")
        print("-" * 60)

        print("\nSource IPs:")
        self.printNetworkDict(self.ip_source_dict)

        print("\nDestination IPs:")
        self.printNetworkDict(self.ip_destination_dict)

        print("\n" + "-" * 60)
        print(f"{'TOP PORTS':^60}")
        print("-" * 60)

        print("\nDestination Ports:")
        self.printNetworkDict(self.remote_port)

        print("\nSource Ports:")
        self.printNetworkDict(self.host_port)

        print("\n" + "=" * 60)
    
    def printNetworkDict(self,data_dict):
        sorted_dict=sorted(data_dict.items(), key=lambda x:x[1], reverse=True)
        total=0
        for key,value in sorted_dict:
            total+=value
        if total==0:
            return
        for key, value in sorted_dict[:5]:
            print(key,"->", value, "->", round((value*100)/total,2),"%")

    def endTime(self):
        self.ending_time=time.time()
    # def getPacketRate(self):


class CaptureDriver:
    def __init__(self,iface,filter):
        self.ifname=iface
        self.user_filter=filter
    
    def startDriver(self, prn_function):
        print("Starting monitoring.....")
        print()
        print("press Ctrl+C to stop.\n")
        sniff(iface=self.ifname, filter=self.user_filter, prn=prn_function, store = False)
        print("\nPacket Capture has been stopped by KeyboardInterrupt.")

