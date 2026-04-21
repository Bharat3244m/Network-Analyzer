import csv
import os

def get_vendor_name(mac_address):
    oui = mac_address.replace(":", "")[:6].upper()
    csv_path = os.path.join(os.path.dirname(__file__), '../../data/mac-vendor.csv')
    try:
        with open(csv_path, mode='r', encoding='utf-8') as file:
            reader = csv.reader(file)
            next(reader) 
            for row in reader:
                if row and row[1] == oui:
                    return row[2]
    except Exception as e:
        return "Unknown"
    return "Unknown"
            


