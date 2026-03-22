# import sqlite3

# conn = sqlite3.connect("database_protocol.db")
# cursor = conn.cursor()

# cursor.execute("SELECT COUNT(*) FROM packets")
# print("Total packets:", cursor.fetchone()[0])

# cursor.execute("SELECT * FROM packets LIMIT 5")
# for row in cursor.fetchall():
#     print(row)

# conn.close()




# import glob
# import os

# # Define the directory path and the database file extension pattern
# folder_path = r'C:\Users\kiit\Desktop\code stadium\networking python\main project\report' # Use a raw string (r) for Windows paths
# db_pattern = os.path.join(folder_path, '*.db')

# # Use glob.glob() to find all files matching the pattern
# database_files = glob.glob(db_pattern)

# print("Database files found:")
# for db_file in database_files:
#     print(db_file)

# from scapy.all import show_interfaces #type:ignore

# show_interfaces()

# from scapy.all import get_if_addr , show_interfaces, get_if_list #type:ignore


# def resolve_iface(name):
#     from scapy.all import get_if_list
#     print(get_if_list())
#     for iface in get_if_list():
#         if name.lower() in iface.lower():
#             return iface
#     return None

# ifname = input("enter the ifname : ")
# print(resolve_iface(ifname))
# print(type(show_interfaces()))

# if not ifname:
#     print("Interface not found")

from scapy.all import conf
    
iface = list(conf.ifaces.values())[0]

print(vars(iface))