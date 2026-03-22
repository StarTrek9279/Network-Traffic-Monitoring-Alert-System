import sqlite3
from datetime import datetime
import os


class DatabaseManager:
    # def __init__(self):
    def __init__(self,paths):
        self.report_dir=os.path.abspath(paths.get("report_dir", "report"))
        os.makedirs(self.report_dir, exist_ok=True)

        self.timestamp=datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        
        self.db_path=os.path.join(self.report_dir,f"database_packet_{self.timestamp}.db")
        self.latest_db_file=os.path.join(self.report_dir, paths.get("latest_db_file","latest_db.txt"))
        with open(self.latest_db_file,'w') as f:
            f.write(self.timestamp+"\n")
        

        self.connection=sqlite3.connect(self.db_path,check_same_thread=False)

        print(f"[INFO] Reports directory: {self.report_dir}")

        self.connection.execute("PRAGMA foreign_keys = ON") 
        self.connection.execute("PRAGMA journal_mode = WAL")  # read about this more
        self.table_cursor=self.connection.cursor()
        self.create_tables()
        self.create_indexes()
        self.insert_protocols()
        self.connection.commit()
        self.ip_cache={}
        self.protocol_cache={}
        self.load_direction()
        self.load_protocol_cache()

        # for packets
        # self.batch_commit_size=100
        # self.batch_commit_counter=0
        # for flows
        # self.batch_flow_commit_size=50
        # self.batch_flow_commit_counter=0
        # for alerts
        # self.batch_alert_commit_size=20
        # self.batch_alert_commit_counter=0

        # global counter to avoid multiple inserts or db access for now ()
        self.global_batch_commit_size=50
        self.global_batch_commit_counter=0


    def create_tables(self):
        self.table_cursor.execute("""CREATE TABLE IF NOT EXISTS protocols(
                                  id INTEGER PRIMARY KEY,
                                  name TEXT UNIQUE NOT NULL)
                                  """)
        self.table_cursor.execute("""CREATE TABLE IF NOT EXISTS ips(
                                  id INTEGER PRIMARY KEY,
                                  ip_address TEXT UNIQUE NOT NULL)           
                                  """)
        
        self.table_cursor.execute("""CREATE TABLE IF NOT EXISTS packets(
                                  id INTEGER PRIMARY KEY,
                                  timestamp REAL NOT NULL,
                                  src_ip_id INTEGER NOT NULL,            
                                  dst_ip_id INTEGER NOT NULL,            
                                  protocol_id INTEGER NOT NULL,            
                                  size INTEGER NOT NULL,            
                                  direction_id INTEGER NOT NULL,            
                                  src_port INTEGER,            
                                  dst_port INTEGER,
                                  FOREIGN KEY(direction_id) REFERENCES direction(id),
                                  FOREIGN KEY(src_ip_id) REFERENCES ips(id),
                                  FOREIGN KEY(dst_ip_id) REFERENCES ips(id),
                                  FOREIGN KEY(protocol_id) REFERENCES protocols(id))         
                                  """)
        
        self.table_cursor.execute("""CREATE TABLE IF NOT EXISTS direction(
                                  id INTEGER PRIMARY KEY,
                                  direction TEXT NOT NULL
                                  )""")
        
        self.table_cursor.execute("""CREATE TABLE IF NOT EXISTS alerts(
                                  id INTEGER PRIMARY KEY,
                                  timestamp REAL NOT NULL,
                                  rule_name TEXT NOT NULL,
                                  severity TEXT NOT NULL,
                                  src_ip_id INTEGER,         
                                  dst_ip_id INTEGER,         
                                  protocol_id INTEGER,
                                  metric_value REAL,
                                  threshold_value REAL,
                                  description TEXT,

                                  FOREIGN KEY(src_ip_id) REFERENCES ips(id),
                                  FOREIGN KEY(dst_ip_id) REFERENCES ips(id),
                                  FOREIGN KEY(protocol_id) REFERENCES protocols(id))         
                                  """)
        
        self.table_cursor.execute("""CREATE TABLE IF NOT EXISTS flows(
                                  id INTEGER PRIMARY KEY,
                                  src_ip_id INTEGER NOT NULL,
                                  dst_ip_id INTEGER NOT NULL,            
                                  src_port INTEGER,            
                                  dst_port INTEGER,
                                  protocol_id INTEGER NOT NULL,    
                                  start_time REAL NOT NULL,
                                  end_time REAL NOT NULL,
                                  duration REAL NOT NULL,
                                  packet_count INTEGER NOT NULL,
                                  byte_count REAL NOT NULL,
                                  FOREIGN KEY(src_ip_id) REFERENCES ips(id),
                                  FOREIGN KEY(dst_ip_id) REFERENCES ips(id),
                                  FOREIGN KEY(protocol_id) REFERENCES protocols(id))         
                                  """)
    
    def create_indexes(self):
        self.table_cursor.execute("CREATE INDEX IF NOT EXISTS index_timestamp ON packets(timestamp)")
        self.table_cursor.execute("CREATE INDEX IF NOT EXISTS index_pkt_src_ip ON packets(src_ip_id)")
        self.table_cursor.execute("CREATE INDEX IF NOT EXISTS index_prot_id ON packets(protocol_id)")
        self.table_cursor.execute("CREATE INDEX IF NOT EXISTS index_alert_timestamp ON alerts(timestamp)")
        self.table_cursor.execute("CREATE INDEX IF NOT EXISTS index_alert_rule ON alerts(rule_name)")
        self.table_cursor.execute("CREATE INDEX IF NOT EXISTS index_alert_src_ip ON alerts(src_ip_id)")

        
        
    def insert_protocols(self):
        self.table_cursor.execute("INSERT OR IGNORE INTO protocols VALUES (1,'TCP')")
        self.table_cursor.execute("INSERT OR IGNORE INTO protocols VALUES (2,'UDP')")
        self.table_cursor.execute("INSERT OR IGNORE INTO protocols VALUES (3,'ICMP')")
        self.table_cursor.execute("INSERT OR IGNORE INTO protocols VALUES (4,'Others')")
    
    def load_protocol_cache(self):
        self.table_cursor.execute("SELECT id, name FROM protocols")
        protocols_items=self.table_cursor.fetchall()
        for id, name in protocols_items:
            self.protocol_cache[name]=id
    
    def load_direction(self):
        self.table_cursor.execute("INSERT OR IGNORE INTO direction VALUES (1,'INBOUND')")
        self.table_cursor.execute("INSERT OR IGNORE INTO direction VALUES (2,'OUTBOUND')")
        self.table_cursor.execute("INSERT OR IGNORE INTO direction VALUES (3,'LOOPBACK')")
        self.table_cursor.execute("INSERT OR IGNORE INTO direction VALUES (4,'OTHERS')")
    
    def get_or_store_ip(self, fetchipadd):
        if fetchipadd in self.ip_cache:
            return self.ip_cache[fetchipadd]
        else:
            self.table_cursor.execute("INSERT OR IGNORE INTO ips (ip_address) VALUES (?)",(fetchipadd,))
            self.table_cursor.execute("SELECT id FROM ips WHERE ip_address=?",(fetchipadd,))
            fetch_id=self.table_cursor.fetchone()[0]
            if fetch_id is None:
                raise ValueError("ID not found for the given ip ")
            self.ip_cache[fetchipadd]=fetch_id
            return fetch_id
        
    def insert_packet(self, 
                      timestamp, 
                      src_pkt_ip, 
                      dst_pkt_ip, 
                      pkt_proto, 
                      pkt_size, 
                      pkt_direction, 
                      pkt_src_port, 
                      pkt_dst_port ):
        src_pkt_id=self.get_or_store_ip(src_pkt_ip)
        dst_pkt_id=self.get_or_store_ip(dst_pkt_ip)
        self.table_cursor.execute("SELECT id FROM direction WHERE direction=?",(pkt_direction,))
        result=self.table_cursor.fetchone()
        if result is None:
            raise ValueError(f"Unknown direction: {pkt_direction}")
        pkt_dir_id = result[0]
        proto_id=self.protocol_cache.get(pkt_proto)
        if proto_id is None:
            raise ValueError(f"Unknown protocol : {pkt_proto}")

        self.table_cursor.execute("""INSERT INTO packets (timestamp, src_ip_id, dst_ip_id, protocol_id, size, direction_id, src_port, dst_port)
                                  VALUES (?,?,?,?,?,?,?,?)""",(timestamp,src_pkt_id,dst_pkt_id,proto_id,pkt_size,pkt_dir_id,pkt_src_port,pkt_dst_port))
        
        # self.batch_commit_counter+=1
        # if self.batch_commit_counter>=self.batch_commit_size:
        #     self.connection.commit()
        #     self.batch_commit_counter=0

        self.global_batch_commit_counter+=1
        if self.global_batch_commit_counter>=self.global_batch_commit_size:
            self.connection.commit()
            self.global_batch_commit_counter=0

    
    def insert_flows(self,
                     src_pkt_ip, 
                     pkt_src_port,
                     dst_pkt_ip, 
                     pkt_dst_port, 
                     pkt_proto,
                     pkt_start_time,
                     pkt_end_time,
                     flow_duration,
                     packet_count,
                     byte_count ):
        src_pkt_id=self.get_or_store_ip(src_pkt_ip)
        dst_pkt_id=self.get_or_store_ip(dst_pkt_ip)
        proto_id=self.protocol_cache[pkt_proto]
        self.table_cursor.execute("""INSERT INTO flows (src_ip_id, dst_ip_id, src_port, dst_port, protocol_id, start_time, end_time,duration,packet_count,byte_count) 
                                  VALUES (?,?,?,?,?,?,?,?,?,?)""",(src_pkt_id, dst_pkt_id, pkt_src_port, pkt_dst_port, proto_id, pkt_start_time, pkt_end_time,flow_duration, packet_count, byte_count))
        
        # self.batch_flow_commit_counter+=1
        # if self.batch_flow_commit_counter>=self.batch_flow_commit_size:
        #     self.connection.commit()
        #     self.batch_flow_commit_counter=0
        
        self.global_batch_commit_counter+=1
        if self.global_batch_commit_counter>=self.global_batch_commit_size:
            self.connection.commit()
            self.global_batch_commit_counter=0

    def insert_alerts(self,
                      timestamp,
                      alert_rule_name,
                      alert_severity,
                      src_pkt_ip,
                      dst_pkt_ip,
                      pkt_proto,
                      alert_metric,
                      alert_threshold, 
                      alert_description):
        src_pkt_id=None
        dst_pkt_id=None
        proto_id=None
        if src_pkt_ip is not None:
            src_pkt_id=self.get_or_store_ip(src_pkt_ip)
        if dst_pkt_ip is not None:
            dst_pkt_id=self.get_or_store_ip(dst_pkt_ip)
        if pkt_proto is not None:
            proto_id=self.protocol_cache[pkt_proto]

        self.table_cursor.execute("""INSERT INTO alerts (timestamp, rule_name, severity, src_ip_id, dst_ip_id, protocol_id, metric_value, threshold_value, description)
                                  VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)""",(timestamp, alert_rule_name, alert_severity, src_pkt_id, dst_pkt_id, proto_id, alert_metric, alert_threshold, alert_description))

        # self.batch_alert_commit_counter+=1
        # if self.batch_alert_commit_counter>=self.batch_alert_commit_size:
        #     self.connection.commit()
        #     self.batch_alert_commit_counter=0
        
        self.global_batch_commit_counter+=1
        if self.global_batch_commit_counter>=self.global_batch_commit_size:
            self.connection.commit()
            self.global_batch_commit_counter=0


    def close_database(self):
        # if self.batch_commit_counter>0 or self.batch_flow_commit_counter>0 or self.batch_alert_commit_counter>0:
            # self.connection.commit()
        if self.global_batch_commit_counter>0:
            self.connection.commit()
        self.connection.close()











