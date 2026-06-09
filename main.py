"""
Security Log Analyzer

Chương trình phân tích nhật ký bảo mật cơ bản:
1. Nhập và làm sạch dữ liệu log thô.
2. Lọc các log nguy hiểm chứa ERROR hoặc CRITICAL.
3. Mã hóa địa chỉ IP trong log nguy hiểm.
4. Thoát chương trình.
"""

raw_logs = []
processed_logs = []


def clean_raw_logs(raw_text):
    """
    Làm sạch chuỗi log thô do người dùng nhập vào.

    Chức năng:
    - Xóa các ký tự đặc biệt gồm: ! @ # $
    - Tách chuỗi thành nhiều dòng log dựa vào dấu ;
    - Xóa khoảng trắng dư ở đầu và cuối mỗi dòng log

    Tham số:
        raw_text (str): Chuỗi log thô người dùng nhập vào.

    Trả về:
        list: Danh sách các dòng log đã được làm sạch.
    """
    remove_table = str.maketrans("", "", "!@#$")
    clean_text = raw_text.translate(remove_table)

    logs = clean_text.split(";")

    clean_logs = [log.strip() for log in logs if log.strip() != ""]

    return clean_logs


def filter_danger_logs():
    """
    Lọc các dòng log nguy hiểm từ biến toàn cục raw_logs.

    Điều kiện lọc:
    - Dòng log có chứa từ khóa ERROR
    - Hoặc dòng log có chứa từ khóa CRITICAL
    - Không phân biệt chữ hoa và chữ thường

    Kết quả được lưu vào biến toàn cục processed_logs.

    Trả về:
        list: Danh sách các dòng log nguy hiểm.
    """
    global processed_logs

    processed_logs = [
        log for log in raw_logs
        if "ERROR" in log.upper() or "CRITICAL" in log.upper()
    ]

    return processed_logs


def mask_ip_in_logs(logs):
    """
    Mã hóa địa chỉ IP trong danh sách log nguy hiểm.

    Cách xử lý:
    - Tách từng dòng log thành các từ bằng split()
    - Tìm từ có dấu chấm .
    - Nếu từ đó có dạng 4 phần giống IP, ví dụ 192.168.1.1
    - Thay 2 phần cuối thành *.*

    Ví dụ:
        192.168.1.1 -> 192.168.*.*

    Tham số:
        logs (list): Danh sách các dòng log nguy hiểm.

    Trả về:
        list: Danh sách log sau khi đã mã hóa IP.
    """
    masked_logs = []

    for log in logs:
        words = log.split()
        new_words = []

        for word in words:
            if "." in word:
                parts = word.split(".")

                if len(parts) == 4:
                    word = ".".join([parts[0], parts[1], "*", "*"])

            new_words.append(word)

        masked_logs.append(" ".join(new_words))

    return masked_logs


def show_menu():
    """
    Hiển thị menu chức năng của chương trình.

    Trả về:
        None
    """
    print("============= SECURITY LOG ANALYZER =============")
    print("1. Nhập và làm sạch dữ liệu Log thô")
    print("2. Lọc các Log cảnh báo mức độ cao (ERROR/CRITICAL)")
    print("3. Mã hóa địa chỉ IP (Masking)")
    print("4. Đóng hệ thống")
    print("=================================================")


def main():
    """
    Hàm chính điều khiển luồng chạy của chương trình.

    Chức năng:
    - Hiển thị menu
    - Nhận lựa chọn từ người dùng
    - Gọi các hàm xử lý tương ứng với từng chức năng

    Trả về:
        None
    """
    global raw_logs

    while True:
        show_menu()
        choice = input("Chọn chức năng (1-4): ")

        if choice == "1":
            print("--- NẠP DỮ LIỆU LOG ---")
            raw_text = input("Nhập chuỗi log thô cách nhau bởi dấu ;: ")

            raw_logs = clean_raw_logs(raw_text)

            print(f"Đã làm sạch và lưu {len(raw_logs)} dòng log vào hệ thống.")

        elif choice == "2":
            print("--- LỌC CẢNH BÁO ---")

            if len(raw_logs) == 0:
                print("Chưa có dữ liệu log, vui lòng thực hiện chức năng 1")
                continue

            danger_logs = filter_danger_logs()

            print(f"Tìm thấy {len(danger_logs)} cảnh báo nguy hiểm:")

            for log in danger_logs:
                print("-", log)

        elif choice == "3":
            print("--- MÃ HÓA IP ---")

            if len(raw_logs) == 0:
                print("Chưa có dữ liệu log, vui lòng thực hiện chức năng 1")
                continue

            if len(processed_logs) == 0:
                print("Chưa có log nguy hiểm, vui lòng thực hiện chức năng 2")
                continue

            safe_logs = mask_ip_in_logs(processed_logs)

            print("Báo cáo log an toàn:")

            for index, log in enumerate(safe_logs, start=1):
                print(f"{index}. {log}")

        elif choice == "4":
            print("Đóng hệ thống Security Log Analyzer.")
            break

        else:
            print("Lựa chọn không hợp lệ, vui lòng nhập từ 1 đến 4.")


main()
