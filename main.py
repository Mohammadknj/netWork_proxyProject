import socket
import threading
import urllib.parse
import time
from datetime import datetime

class proxy:
    def __init__(self, host='localhost', port=8080, max_connections=10):
        self.host = host
        self.port = port
        self.max_connections = max_connections
        self.cache = {}
        self.blacklist = ['digikala', 'dangerous-domain.org']
        self.connection_count = 0
        # برای همگام سازی دسترسی ترد ها به منابع
        self.connection_lock = threading.Lock()
        
    def caching(self, client_address, data, method, url):
        try:
            # بررسی و ذخیره در کش
            lines = data.decode().split('\r\n')
            # e.g => respone_lines = HTTP/1.1 200 OK
            if lines:
                status_line = lines[0]
                status_code = int(status_line.split()[1])
                if status_code != 200 :
                    return False, status_code
                # حلقه پایین برای اینه که اگه گفته بود کش سیو نشه یا شخصیه سیوش نکنیم
                for line in lines[1:]:
                    if not line:
                        break
                    key, value = line.split(':',1)
                    if key.lower().strip() == "cache-control":
                        if value.lower().strip() == 'no-store' or value == 'private':
                            return False, status_code
                        
                key = f"{method}_{url}"
                self.cache[key] = (data, time.time())
                self.logging(client_address[0], method, url, status_code, "CACHE_STRORED")
                return True, 200
            else:
                return False, "000"
                        
        except Exception as e:
            print(f"Error while caching {e}")
       
    def logging(self, client_ip, method, url, status, cache_result=""):
        time_stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        str = f"{time_stamp} {client_ip} {method} {url} {status} {cache_result}\n"
        # "a" برای اینکه اگه فایل وجود نداشت بسازه و اگه بود بهش append کنه
        # "utf-8" برای پشتیبانی از فارسی
        with open("proxy.log", "a", encoding="utf-8") as log:
            log.write(str)
        print(str)

    def is_in_blacklist(self, host):
        for itr in self.blacklist:
            #  باعث میشه اگه زدی digikala/iphone باز هم بن شه
            if itr == host or host.split('.')[0] == itr:
            # if itr == host:
                return True
        return False

    def handle_http_request(self, client_socket, client_address, method, url, headers):
        try:   
            # استخراج host و port از URL به کمک این کتابخونه برای استخراج حرفه ای و مطمئن تر
            parsed_url = urllib.parse.urlparse(url)
            host = parsed_url.netloc
            path = parsed_url.path or '/'
            port = parsed_url.port
            # گاهی اوقات در url پورت هم نوشته میشه که طبق 2 خط بالاتر میاد جزو host
            if ':' in host:
                host, port = host.split(':')
            port = int(port) if port else 80
            
            if self.is_in_blacklist(host) == True:
                response = "HTTP/1.1 403 Forbidden\r\n\r\nDomain blocked by proxy"
                client_socket.send(response.encode())
                self.logging(client_address[0], method, url, "403", "BLOCKED")
                return
            
            # چک کردن برای بازیابی از کش
            cache_key = f"{method}_{url}"
            if cache_key in self.cache:
                cached_data, cache_time = self.cache[cache_key]
                # 1 دقیقه
                if time.time() - cache_time < 60:
                    self.logging(client_address[0], method, url, "200", "CACHE_HIT")
                    client_socket.send(cached_data)
                    return
                else: # تاریخ انقضاش گذشته
                    del self.cache[cache_key]
            
            # ایجاد اتصال به سرور مقصد
            server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            server_socket.settimeout(10)
            server_socket.connect((host, port))
            
            # ساخت درخواست جدید
            new_req = f"{method} {path} HTTP/1.1 \r\n"
            for key, value in headers.items():
                # این هدر فقط برای ارتباط با سروره و اگه به مقصد بفرستیم استباه میشه و امنیت هم به خطر می افته
                if key.lower() not in ['proxy-connection', 'proxy-authorization']:
                    new_req += f"{key}: {value}\r\n"
                    
            new_req += f"Host: {host}\r\n"
            new_req += "Connection: close\r\n\r\n"
            
            server_socket.send(new_req.encode())
            
            data = b""
            while True:
                chunk = server_socket.recv(4096)
                if not chunk:
                    break
                data += chunk
            
            client_socket.send(data)
            
            result, code = self.caching(client_address, data, method, url)
            if result == False:
                self.logging(client_address[0], method, url, str(code), "CACHE_MISS")
            
            server_socket.close()                  
                 
        except Exception as e:
            print(f"Error while handling http request {e}")
            error_response = "HTTP/1.1 500 Internal Server Error\r\n\r\nProxy Error"
            client_socket.send(error_response.encode())
            self.logging(client_address[0], method, url, "500", "ERROR")
               
    def handle_https_connect(self, client_socket, client_address, url, headers):
        try:
            # استخراج host و port
            host_port = url.split(':')
            host = host_port[0]
            port = int(host_port[1]) if len(host_port) > 1 else 443   
            
            if self.is_in_blacklist(host) == True:
                response = "HTTP/1.1 403 Forbidden\r\n\r\nDomain blocked by proxy"
                client_socket.send(response.encode())
                self.logging(client_address[0], "CONNECT", url, "403", "BLOCKED")
                return
            # در https پروکسی نباید محتوای بسته را بخواند یا آن را کش کند. فقط باید تونل بزند
            # اگر فورا 200 اوکی نمیفرستادیم ارتباط تایم اوت میشد
            
            # ایجاد اتصال به سرور مقصد
            server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            server_socket.settimeout(10)
            server_socket.connect((host, port))
            
            # ارسال پاسخ موفق به کلاینت تا شروع به ارسال داده کند
            client_socket.send(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            
            self.logging(client_address[0], "CONNECT", url, "200", "TUNNEL")
            
            # تونل زدن داده‌ها بین کلاینت و سرور
            self.tunnel_data(client_socket, server_socket)
            
        except Exception as e:
            print(f"Error while handling https request {e}")
            error_response = "HTTP/1.1 500 Connection Failed\r\n\r\n"
            client_socket.send(error_response.encode())
            self.logging(client_address[0], "CONNECT", url, "500", "ERROR")

    def tunnel_data(self, client_socket, server_socket):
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

    def proxyhandler(self, client_socket, client_address):
        try:
            # قفل کردن همه تردها برای جلوگیری از تداخل
            with self.connection_lock:
                if self.connection_count >= self.max_connections:
                    client_socket.send(b"HTTP/1.1 503 Service Unavailable\r\n\r\nToo many connections")
                    client_socket.close()
                    return
                self.connection_count += 1
            
            # at most 4096 bytes
            data = client_socket.recv(4096)
            if not data:
                return
            
            # parsing data
            try:
                data = data.decode().split('\r\n')
                method, url = data[0].split()[:2] 
                if not method:
                    return
                headers = {}
                for line in data[1:]:
                    if not line:
                        break
                    if ':' in line:
                        key, value = line.split(':',1)
                        headers[key.strip()] = value.strip()
            except:
                print("Error while parsing")
                return
            
            if method == "CONNECT":
                self.handle_https_connect(client_socket, client_address, url, headers)
            else:
                self.handle_http_request(client_socket, client_address, method, url, headers)          
                            
        except:
            print("Error while handling proxy\n")
        finally:
            with self.connection_lock:
                self.connection_count-=1
            client_socket.close()
                        
    def main(self):
        try:
            # socket.AF_INET == using ipv4
            # socket.SOCK_STREAM == using TCP
            # starting socket
            server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            # کاربرد: اگر برنامه crash کرد یا بستیم، بتوانیم سریعاً دوباره روی همان پورت اجرا شویم
            server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            # connect to port
            server_socket.bind((self.host, self.port))
            # یعنی ۵ اتصال همزمان می‌تواند منتظر بمانند
            server_socket.listen(5) 
            print(f"Running on:  {self.host}:{self.port}")
            
            while(True):
                # منتظر یک درخواست میمونه و وقتی رسید قبولش میکنه
                client_socket, client_address = server_socket.accept()
                print(f"new connection from: {client_address}")
                # ساخت ترد و رفتن به تابع هندل کردنش
                handle = threading.Thread(target=self.proxyhandler, args=(client_socket, client_address))                
                # خط پایین برای اینه که وقتی ترد اصلی متوقف شد همه ترد ها متوقف شن و برنامه کلا تموم شه
                handle.daemon = True
                handle.start()            
        
        except:
            print("Proxy has been errored\n")
        finally:
            server_socket.close()
            

# اجرای پروکسی
if __name__ == "__main__":
    p = proxy()
    p.main()