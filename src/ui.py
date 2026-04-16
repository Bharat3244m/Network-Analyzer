from tabulate import tabulate


def display_status(devices):

    if not devices:
        print("\n--- Active Devices ---")
        print("No devices found.")
        return
    
    table_data = [
        [dev['ip'], dev['mac'], dev.get('hostname', 'N/A')]
        for dev in devices
    ]
    
    headers = ['IP Address', 'MAC Address', 'Hostname']
    
    print("\n--- Active Devices ---")
    print(tabulate(table_data, headers=headers, tablefmt='grid'))
    print(f"\nTotal: {len(devices)} device(s)")
