"""GNT discovery for Pythonista 3. Only queries device information."""
import socket
import time
import json
import ipaddress

REQUEST = bytes.fromhex("00000000 0400 0104 0900")


def decode(data, ip):
    if len(data) < 97 or data[6:8] != bytes([1, 4]):
        return None
    if int.from_bytes(data[4:6], "little") + 6 != len(data):
        return None
    if sum(data[4:-2]) % 65536 != int.from_bytes(data[-2:], "little"):
        return None
    serial = data[77:90]
    return dict(type="GNT RCU", ip_address=ip,
                id_can=".".join(map(str, data[3::-1])),
                serial_no=serial.decode("ascii") if serial.isdigit() else "")


def discover(target="", factory=socket.socket):
    if target:
        addr = ipaddress.IPv4Address(target)
        if not any(addr in ipaddress.ip_network(net) for net in
                   ("192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12", "169.254.0.0/16")):
            raise ValueError("Hãy nhập IP nội bộ của RCU.")
    found = {}
    with factory(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("", 5678))
        if not target:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.sendto(REQUEST, (target or "255.255.255.255", 1234))
        end = time.monotonic() + 5
        while time.monotonic() < end:
            s.settimeout(max(0.01, end - time.monotonic()))
            try:
                data, (ip, port) = s.recvfrom(4096)
            except socket.timeout:
                break
            if target and target != ip:
                continue
            unit = decode(data, ip)
            if unit:
                found[ip, unit["id_can"]] = unit
    return list(found.values())


def main():
    import clipboard
    import console
    import dialogs
    while True:
        choice = dialogs.list_dialog("GNT · Cùng Wi-Fi với RCU", ["Quét Wi-Fi (5 giây)", "Kiểm tra theo IP"])
        if not choice:
            return
        target = ""
        if choice.startswith("Kiểm"):
            target = console.input_alert("IP của RCU", "Ví dụ 192.168.1.10").strip()
            if not target:
                continue
        try:
            console.show_activity("Đang tìm RCU…")
            units = discover(target)
            message = "Không có phản hồi."
        except (OSError, ValueError) as err:
            units = []
            message = str(err)
        finally:
            console.hide_activity()
        if units:
            summary = "\n".join(x["ip_address"] + "   CAN " + x["id_can"] for x in units[:8])
            console.alert("Tìm thấy %d RCU" % len(units), summary, "Sao chép kết quả")
            clipboard.set(json.dumps(units))
            console.alert("Đã sao chép", "Mở GNT-Web, chọn Dán kết quả rồi dán vào ô.", "Xong", hide_cancel_button=True)
            return
        console.alert("Chưa tìm thấy RCU", message + "\nKiểm tra quyền Mạng cục bộ, Wi-Fi và thử theo IP nếu iOS chặn broadcast.", "Thử lại")


if __name__ == "__main__":
    main()
