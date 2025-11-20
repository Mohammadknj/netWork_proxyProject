import socket
import threading
import urllib.parse
import time
from datetime import datetime


class SmartProxy:
    def __init__(self, host='localhost', port=8080, max_connections=10):
        self.host = host
        self.port = port
        self.max_connections = max_connections
        self.cache = {}
        self.blacklist = ['pornhub.com', 'dangerous-domain.org']
        self.connection_count = 0
        # برای همگام سازی دسترسی ترد ها به منابع
        self.connection_lock = threading.Lock()
        
    def log_request(self, client_ip, method, url, status, cache_result=""):
        """ثبت لاگ درخواست‌ها"""
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        log_entry = f"[{timestamp}] {client_ip} {method} {url} {status} {cache_result}\n"
        
        # "a" برای اینکه اگه فایل وجود نداشت بسازه و اگه بود بهش append کنه
        # "utf-8" برای پشتیبانی از فارسی
        with open("proxy.log", "a", encoding="utf-8") as log_file:
            log_file.write(log_entry)
        print(log_entry.strip())

    def is_blacklisted(self, host):
        """بررسی لیست سیاه دامنه"""
        return any(blacklisted in host for blacklisted in self.blacklist)

    def parse_http_request(self, request_data):
        """پارس کردن درخواست HTTP"""
        try:
            # decode: برای تبدیل باینری به استرینگ
            lines = request_data.decode().split('\r\n')
            if not lines:
                return None, None, None
            
            # پارس خط اول درخواست
            method, url, version = lines[0].split()[:3]
            
            # استخراج هدرها و ریختن داخل مپ
            headers = {}
            for line in lines[1:]:
                if not line:
                    break
                if ':' in line:
                    key, value = line.split(':', 1)
                    headers[key.strip()] = value.strip()
            
            return method, url, headers
        except Exception as e:
            print(f"Error parsing request: {e}")
            return None, None, None

    def create_cache_key(self, method, url):
        """ایجاد کلید برای کش"""
        return f"{method}_{url}"

    def should_cache(self, headers, status_code):
        """بررسی آیا پاسخ باید کش شود یا نه"""
        if status_code != 200:
            return False
        
        # اگه مقدار موجود در کلید cache-control برابر بود با no-store  OR  private اونو کش نکن
        cache_control = headers.get('Cache-Control', '')
        if 'no-store' in cache_control or 'private' in cache_control:
            return False
        
        return True

    def handle_http_request(self, client_socket, client_addr, method, url, headers):
        """مدیریت درخواست HTTP معمولی"""
        try:
            # استخراج host و port از URL
            parsed_url = urllib.parse.urlparse(url)
            host = parsed_url.netloc
            path = parsed_url.path or '/'
            
            if ':' in host:
                host, port_str = host.split(':')
                port = int(port_str)
            else:
                port = 80
            
            # بررسی لیست سیاه
            if self.is_blacklisted(host):
                response = "HTTP/1.1 403 Forbidden\r\n\r\nDomain blocked by proxy"
                client_socket.send(response.encode())
                self.log_request(client_addr[0], method, url, "403", "BLOCKED")
                return
            
            # بررسی کش
            cache_key = self.create_cache_key(method, url)
            if cache_key in self.cache:
                cached_data, cache_time = self.cache[cache_key]
                # بررسی انقضای کش (5 دقیقه)
                if time.time() - cache_time < 300:
                    client_socket.send(cached_data)
                    self.log_request(client_addr[0], method, url, "200", "CACHE_HIT")
                    return
                else:
                    del self.cache[cache_key]
            
            # ایجاد اتصال به سرور مقصد
            server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            server_socket.settimeout(10)
            server_socket.connect((host, port))
            
            # ساخت درخواست جدید
            request_line = f"{method} {path} HTTP/1.1\r\n"
            new_headers = ""
            for key, value in headers.items():
                # این هدر فقط برای ارتباط با سروره و اگه به مقصد بفرستیم استباه میشه و امنیت هم به خطر می افته
                if key.lower() not in ['proxy-connection', 'proxy-authorization']:
                    new_headers += f"{key}: {value}\r\n"
            
            new_headers += f"Host: {host}\r\n"
            new_headers += "Connection: close\r\n\r\n"
            
            full_request = request_line + new_headers
            server_socket.send(full_request.encode())
            
            # دریافت پاسخ از سرور
            response_data = b""
            while True:
                chunk = server_socket.recv(4096)
                if not chunk:
                    break
                response_data += chunk
            
            # ارسال پاسخ به کلاینت
            client_socket.send(response_data)
            
            # بررسی و ذخیره در کش
            response_lines = response_data.decode().split('\r\n')
            # e.g => respone_lines = HTTP/1.1 200 OK
            if response_lines:
                status_line = response_lines[0]
                status_code = status_line.split()[1] if len(status_line.split()) > 1 else "000"
                
                response_headers = {}
                for line in response_lines[1:]:
                    if not line:
                        break
                    if ':' in line:
                        key, value = line.split(':', 1)
                        response_headers[key.strip()] = value.strip()
                
                if self.should_cache(response_headers, int(status_code)):
                    self.cache[cache_key] = (response_data, time.time())
                    cache_result = "CACHE_STORED"
                else:
                    cache_result = "CACHE_MISS"
                
                self.log_request(client_addr[0], method, url, status_code, cache_result)
            
            server_socket.close()
            
        except Exception as e:
            print(f"HTTP request error: {e}")
            error_response = "HTTP/1.1 500 Internal Server Error\r\n\r\nProxy Error"
            client_socket.send(error_response.encode())
            self.log_request(client_addr[0], method, url, "500", "ERROR")

    def handle_https_connect(self, client_socket, client_addr, url, headers):
        """مدیریت درخواست HTTPS با روش CONNECT"""
        try:
            # استخراج host و port
            host_port = url.split(':')
            host = host_port[0]
            port = int(host_port[1]) if len(host_port) > 1 else 443
            
            # بررسی لیست سیاه
            if self.is_blacklisted(host):
                response = "HTTP/1.1 403 Forbidden\r\n\r\nDomain blocked by proxy"
                client_socket.send(response.encode())
                self.log_request(client_addr[0], "CONNECT", url, "403", "BLOCKED")
                return
            
            # در https پروکسی نباید محتوای بسته را بخواند یا آن را کش کند. فقط باید تونل بزند
            # اگر فورا 200 اوکی نمیفرستادیم ارتباط تایم اوت میشد
            
            # ایجاد اتصال به سرور مقصد
            server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            server_socket.settimeout(10)
            server_socket.connect((host, port))
            
            # ارسال پاسخ موفق به کلاینت
            client_socket.send(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            
            self.log_request(client_addr[0], "CONNECT", url, "200", "TUNNEL")
            
            # تونل زدن داده‌ها بین کلاینت و سرور
            self.tunnel_data(client_socket, server_socket)
            
        except Exception as e:
            print(f"HTTPS CONNECT error: {e}")
            error_response = "HTTP/1.1 500 Connection Failed\r\n\r\n"
            client_socket.send(error_response.encode())
            self.log_request(client_addr[0], "CONNECT", url, "500", "ERROR")

    def tunnel_data(self, client_socket, server_socket):
        """تونل زدن داده‌های دوطرفه"""
        def forward(source, destination):
            try:
                while True:
                    data = source.recv(4096)
                    if not data:
                        break
                    destination.send(data)
            except:
                pass
        
        # ایجاد thread برای انتقال داده در هر دو جهت
        client_to_server = threading.Thread(target=forward, args=(client_socket, server_socket))
        server_to_client = threading.Thread(target=forward, args=(server_socket, client_socket))
        
        client_to_server.start()
        server_to_client.start()
        
        client_to_server.join()
        server_to_client.join()
        
        client_socket.close()
        server_socket.close()

    def handle_client(self, client_socket, client_addr):
        """مدیریت هر کلاینت متصل"""
        try:
            with self.connection_lock:
                if self.connection_count >= self.max_connections:
                    client_socket.send(b"HTTP/1.1 503 Service Unavailable\r\n\r\nToo many connections")
                    client_socket.close()
                    return
                self.connection_count += 1
            
            # دریافت داده از کلاینت
            request_data = client_socket.recv(4096)
            if not request_data:
                return
            
            # پارس درخواست
            method, url, headers = self.parse_http_request(request_data)
            
            if not method:
                return
            
            # تشخیص نوع درخواست
            if method == "CONNECT":
                self.handle_https_connect(client_socket, client_addr, url, headers)
            else:
                self.handle_http_request(client_socket, client_addr, method, url, headers)
                
        except Exception as e:
            print(f"Client handling error: {e}")
        finally:
            with self.connection_lock:
                self.connection_count -= 1
            client_socket.close()

    def start(self):
        """شروع پروکسی سرور"""
        try:
            # socket.AF_INET == using ipv4
            # socket.SOCK_STREAM == using TCP
            server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM) # 📍 ایجاد سوکت
            # کاربرد: اگر برنامه crash کرد یا بستیم، بتوانیم سریعاً دوباره روی همان پورت اجرا شویم
            server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server_socket.bind((self.host, self.port)) # 📍 ایجاد اتصال به پورت
            # یعنی ۵ اتصال همزمان می‌تواند منتظر بمانند
            server_socket.listen(5) #گوش دادن به اتصالات
            
            print(f"🧠 Running on:  {self.host}:{self.port}")
            print(f"📝 logs saves in proxy.log")
            print(f"🚫 banned domains:  {self.blacklist}")
            # print("⏹️ press cntrl + c to exit")
            print(f"✅ PROXY STARTED - Waiting for connections...")
            
            while True:
                client_socket, client_addr = server_socket.accept()
                print(f"🟢 Client connected: {client_addr}")
                # print(f"✅ PROXY STARTED - Waiting on {self.host}:{self.port}")
                # print(f"✅ PROXY STARTED - Waiting on {self.host}:{self.port}")
                client_handler = threading.Thread(
                    target=self.handle_client, 
                    args=(client_socket, client_addr)
                )
                client_handler.daemon = True
                client_handler.start()
                
        # except KeyboardInterrupt:
        #     print("\n🛑 proxy stopped")
        except Exception as e:
            print(f"Error while running server: {e}")
        finally:
            server_socket.close()

# اجرای پروکسی
if __name__ == "__main__":
    proxy = SmartProxy(port=8080, max_connections=20)
    proxy.start()