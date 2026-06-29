import socket
import sys
import argparse
import json
from datetime import datetime
from threading import Thread, Lock

# Terminal Renklendirme Kodları (ANSI Escape Sequences)
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
BLUE = "\033[94m"
CYAN = "\033[96m"
RESET = "\033[0m"
BOLD = "\033[1m"

print_lock = Lock()
results_lock = Lock()
open_ports_results = []

# Portların genel siber güvenlik risk tanımları
PORT_INFO = {
    21: {"service": "FTP", "severity": "YÜKSEK", "desc": "Şifrelemesiz dosya aktarımı. Brute-force ve sniffing riski."},
    22: {"service": "SSH", "severity": "DÜŞÜK", "desc": "Güvenli yönetim arayüzü. Güncel değilse zafiyet barındırabilir."},
    23: {"service": "Telnet", "severity": "KRİTİK", "desc": "Tamamen şifrelemesiz metin aktarımı. Kesinlikle kapatılmalı!"},
    25: {"service": "SMTP", "severity": "ORTA", "desc": "E-posta sunucusu. E-posta taklidi (spoofing) riski."},
    53: {"service": "DNS", "severity": "ORTA", "desc": "DNS Sunucusu. Önbellek zehirlenmesi veya DDoS yükseltme riski."},
    80: {"service": "HTTP", "severity": "ORTA", "desc": "Şifrelemesiz web trafiği. Yönetim paneli sızıntı riski."},
    443: {"service": "HTTPS", "severity": "DÜŞÜK", "desc": "Şifreli web trafiği. SSL/TLS yapılandırma zafiyetleri olabilir."},
    445: {"service": "SMB", "severity": "YÜKSEK", "desc": "Dosya paylaşımı. EternalBlue benzeri kritik exploit riski."},
    3306: {"service": "MySQL", "severity": "YÜKSEK", "desc": "Veritabanı portu. Dışarı açıksa yetkisiz erişim riski."},
    3389: {"service": "RDP", "severity": "YÜKSEK", "desc": "Uzak Masaüstü. Kaba kuvvet ve BlueKeep exploit riski."},
    8080: {"service": "HTTP-Alt", "severity": "ORTA", "desc": "Genelde test veya yönetim panelleri barındırır."}
}

def get_severity_color(severity):
    if severity in ["YÜKSEK", "KRİTİK"]: return RED
    if severity == "ORTA": return YELLOW
    return GREEN

def get_banner(s):
    try:
        s.send(b"Hello\r\n")
        banner = s.recv(1024).decode('utf-8', errors='ignore').strip()
        # Satır atlamalarını temizle ve çıktıyı kırp
        banner = " ".join(banner.split())
        return banner[:40] if banner else "Banner döndürülmedi (Servis aktif)"
    except Exception:
        return "Banner Alınamadı"

def normal_scan_port(target_host, port):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2.0)
        
        result = s.connect_ex((target_host, port))
        
        if result == 0:
            banner = get_banner(s)
            
            # Port bilgisini çek, tanımlı değilse varsayılan ata
            info = PORT_INFO.get(port, {"service": "Bilinmeyen", "severity": "ORTA", "desc": "Detaylı bilgi bulunmuyor."})
            sev_color = get_severity_color(info["severity"])
            
            with print_lock:
                # Canlı ve dinamik tablo satırı basımı
                print(f"{GREEN}[+]{RESET} {BOLD}{port:<7}{RESET} "
                      f"{BLUE}{info['service']:<10}{RESET} "
                      f"{sev_color}{info['severity']:<10}{RESET} "
                      f"{CYAN}{banner:<35}{RESET} "
                      f"\n    {YELLOW}└─ Risk Notu:{RESET} {info['desc']}\n")
            
            with results_lock:
                open_ports_results.append({
                    "port": port,
                    "service": info["service"],
                    "severity": info["severity"],
                    "banner": banner,
                    "risk_description": info["desc"]
                })
        s.close()
    except socket.error:
        pass

def main():
    parser = argparse.ArgumentParser(description="Gelişmiş Siber Güvenlik Port Tarayıcı v2")
    parser.add_argument("-t", "--target", required=True, help="Hedef IP veya Domain")
    parser.add_argument("-p", "--ports", help="Portlar (Örn: 22,80)")
    parser.add_argument("-o", "--output", help="JSON Raporu")
    
    args = parser.parse_args()
    
    try:
        target_ip = socket.gethostbyname(args.target)
    except socket.gaierror:
        print(f"\n{RED}[-] {args.target} çözümlenemedi.{RESET}")
        sys.exit()

    if args.ports:
        ports_to_scan = [int(p.strip()) for p in args.ports.split(",")]
    else:
        ports_to_scan = sorted(list(PORT_INFO.keys()))

    start_time = datetime.now()
    
    # Şık Karşılama Ekranı ve Tablo Başlığı
    print(f"\n{BOLD}{BLUE}" + "="*80 + f"{RESET}")
    print(f"{BOLD} HEDEF          :{RESET} {target_ip}")
    print(f"{BOLD} BAŞLANGIÇ      :{RESET} {start_time.strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{BOLD}{BLUE}" + "="*80 + f"{RESET}\n")
    
    print(f"{BOLD}{'PORT':<10}{'SERVİS':<11}{'RİSK':<11}{'YAKALANAN BANNER (İLK VERİ)':<35}{RESET}")
    print("-" * 80)

    threads = []
    for port in ports_to_scan:
        t = Thread(target=normal_scan_port, args=(target_ip, port))
        threads.append(t)
        t.start()
        
    for t in threads:
        t.join()

    print("-" * 80)
    print(f"{GREEN}[*] Tarama tamamlandı.{RESET}")

    if args.output:
        report_data = {
            "target_ip": target_ip,
            "scan_time": str(start_time),
            "findings": open_ports_results
        }
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(report_data, f, indent=4, ensure_ascii=False)
        print(f"{GREEN}[+] Detaylı siber güvenlik raporu '{args.output}' dosyasına kaydedildi.{RESET}")

if __name__ == "__main__":
    main()