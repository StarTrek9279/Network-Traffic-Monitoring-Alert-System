import matplotlib.pyplot as plt  # type:ignore
import sqlite3
import os 
from config_loader import load_config


# for analytics of a random scan
# connection=sqlite3.connect('report/database_packet_2026-02-28_02-43-32.db')
# connection.execute("PRAGMA foreign_keys = ON")    
# cursor=connection.cursor()
# cursor.execute("SELECT MIN(timestamp) FROM packets")




def proto_band_pie(ax,cursor):
    cursor.execute("""SELECT p.name AS protocol_name , SUM(size) AS total_size
                FROM packets pa 
                JOIN protocols p ON pa.protocol_id=p.id
                GROUP BY p.name, p.id""") 
    items=cursor.fetchall()
    protocol_label=[]
    size_value=[]
    for i in items:
        protocol_label.append(i[0])
        size_value.append(round(i[1]/(1024*1024),3))
    ax.pie(size_value, labels=protocol_label,autopct="%1.1f%%")
    ax.set_title("Protocol Bandwidth Distribution")
    

def in_out_loop_bar(ax,cursor):
    cursor.execute("""SELECT direction_id, SUM(size)
                   FROM packets 
                   GROUP BY direction_id;""")
    items=cursor.fetchall()
    direction_label=[]
    direction_size=[]
    for i in items:
        cursor.execute("""SELECT direction FROM direction WHERE id=?""",(i[0],))
        dir=cursor.fetchone()[0]
        direction_label.append(dir)
        direction_size.append(round(i[1]/(1024*1024),3))
    # ax.bar(direction_size, labels=direction_label)
    ax.bar(direction_label, direction_size)
    ax.set_xlabel("Direction")
    ax.set_ylabel("Bandwidth (MB)")
    ax.set_title("Bandwidth distribution by Direction")
    

def top_five_dest_barh(ax,cursor):
    cursor.execute("""SELECT i.ip_address, SUM(byte_count)
                   FROM flows AS f
                   JOIN ips i ON f.dst_ip_id=i.id
                   GROUP BY dst_ip_id
                   ORDER BY SUM(byte_count) DESC
                   LIMIT 5
                   """)
    items=cursor.fetchall()
    destination_ip_label=[]
    destination_ip_total_transfer=[]
    for i in items:
        destination_ip_label.append(i[0])
        destination_ip_total_transfer.append(round(i[1]/(1024*1024),3))
    ax.barh(destination_ip_label, destination_ip_total_transfer)
    ax.set_xlabel("Total Transfer Size (MB)")
    ax.set_ylabel("Destination IP")
    ax.set_title("Top 5 Destination IP Bandwidth Transfer")
    # ax.tight_layout()
    

def top_five_src_barh(ax,cursor):
    cursor.execute("""SELECT i.ip_address, SUM(f.byte_count) AS total_bytes
                   FROM flows AS f
                   JOIN ips i ON f.src_ip_id = i.id
                   GROUP BY i.ip_address
                   ORDER BY total_bytes DESC
                   LIMIT 5;
                   """)
                #    WHERE i.ip_address != '10.180.142.190'
    items=cursor.fetchall()
    source_ip_label=[]
    source_ip_total_transfer=[]
    for i in items:
        source_ip_label.append(i[0])
        source_ip_total_transfer.append(round(i[1]/(1024*1024),3))
    

    ax.barh(source_ip_label, source_ip_total_transfer)
    ax.set_xlabel("Total Transfer Size (MB)")
    ax.set_ylabel("Source IP")
    ax.set_title("Top 5 Source IP Bandwidth Transfer")
    # ax.tight_layout()
    

def rate_vs_time_line(ax,cursor,first_timestamp):
    cursor.execute("""SELECT CAST(timestamp AS INTEGER) AS second, 
                   COUNT(*) AS packet_count
                   FROM packets
                   GROUP BY second
                   ORDER BY second;
                   """)
    items=cursor.fetchall()
    timestamp_label=[]
    packet_count=[]
    for i in items:
        timestamp_label.append(i[0]-first_timestamp)
        packet_count.append(i[1])
    
    ax.plot(timestamp_label,packet_count)
    ax.grid(True)
    ax.set_title("Packet Count VS Time")
    ax.set_xlabel("Time (sec)")
    ax.set_ylabel("Number of Packet")
    


def bandwidth_vs_time_line(ax,cursor,first_timestamp):
    cursor.execute("""SELECT CAST(timestamp AS INTEGER) AS second,
                   SUM(SIZE) AS packet_size
                   FROM packets
                   GROUP BY second
                   ORDER BY second""")
    items=cursor.fetchall()
    timestamp_label=[]
    packet_size=[]
    for i in items:
        timestamp_label.append(i[0]-first_timestamp)
        packet_size.append(i[1]/(1024*1024))
    
    ax.plot(timestamp_label, packet_size)
    ax.grid(True)
    ax.set_title("Bandwidth")
    ax.set_xlabel("Time (sec)")
    ax.set_ylabel("Size (MB)")
    
def main():

    config=load_config("config.json")
    paths =config.get("paths",{})

    report_dir=paths.get("report_dir","report")
    latest_db_file=os.path.join(report_dir,paths.get("latest_db_file", "latest_db.txt"))

    timestamp="NULL"
    with open(latest_db_file,'r') as f:
        timestamp=f.read().strip()

    # for analytics of the last scan 
    db_path=os.path.join(report_dir,f"database_packet_{timestamp}.db")

    
    connection=sqlite3.connect(db_path)
    # connection=sqlite3.connect(f'report/packet_2026-03-20_21-49-50.db')
    connection.execute("PRAGMA foreign_keys = ON")    
    cursor=connection.cursor()
    cursor.execute("SELECT MIN(timestamp) FROM packets")
    first_timestamp=int(cursor.fetchone()[0])

    fig1, axs1 = plt.subplots(2, 2, figsize=(14, 10))

    proto_band_pie(axs1[0,0],cursor)
    in_out_loop_bar(axs1[0,1],cursor)
    top_five_src_barh(axs1[1,0],cursor)
    top_five_dest_barh(axs1[1,1],cursor)

    fig1.suptitle("Network Traffic Distribution", fontsize=16)
    plt.tight_layout()

    # saving plots to the plots folder and giving the path to the user 

    plots_dir = paths.get("plots_dir", "plots")
    os.makedirs(plots_dir, exist_ok=True)
    print(f"[INFO] Plots saved to: {os.path.abspath(plots_dir)}")
    fig1.savefig(os.path.join(plots_dir, f"distribution_plots_{timestamp}.png"), dpi=300)

    fig2, axs2 = plt.subplots(2, 1, figsize=(14, 8))

    rate_vs_time_line(axs2[0],cursor,first_timestamp)
    bandwidth_vs_time_line(axs2[1],cursor,first_timestamp)

    fig2.suptitle("Network Rate Distribution", fontsize=16)
    plt.tight_layout()


    fig2.savefig(os.path.join(plots_dir, f"rate_plots_{timestamp}.png"), dpi=300)

    plt.show()

    connection.close()


if __name__ == "__main__":
    main()

