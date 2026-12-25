# homework20

| Rule | Exact Suricata Rule (`local.rules` on `debian1`) | How It Was Triggered & Checked (`kalii` & `debian1`) |

| **Rule 1** | `alert icmp any any -> $HOME_NET any (msg:"ICMP Ping Detected"; sid:1000001; rev:1;)` | **On `kalii`:** `ping -c 3 192.168.56.10` |

| **Rule 2** | `alert tcp any any -> $HOME_NET any (msg:"TCP FIN flag detected"; flags:F; sid:1000002; rev:1;)` | **On `kalii`:** `sudo nmap -n -sF -p 80 192.168.56.10` |

| **Rule 3** | `alert tcp any any -> $HOME_NET any (msg:"TCP RST flag detected"; flags:R; sid:1000003; rev:1;)` | **On `kalii`:** `sudo nmap -n -sS --scanflags RST -p 80 192.168.56.10` |

| **Rule 4** | `alert tcp any any -> $HOME_NET any (msg:"TCP Xmas Scan detected"; flags:FPU; sid:1000004; rev:1;)` | **On `kalii`:** `sudo nmap -n -sX -p 80 192.168.56.10` |

| **Rule 5** | `alert tcp any any -> $HOME_NET any (msg:"TCP NULL Scan detected"; flags:0; sid:1000005; rev:1;)` | **On `kalii`:** `sudo nmap -n -sN -p 80 192.168.56.10` |

| **Rule 6** | `alert tcp any any -> $HOME_NET any (msg:"Invalid TCP SYN+FIN flags"; flags:SF; sid:1000006; rev:1;)` | **On `kalii`:** `sudo nmap -n -sS --scanflags SF -p 80 192.168.56.10` |

| **Rule 7** | `alert tcp any any -> $HOME_NET any (msg:"Traffic directed to server"; flow:to_server; sid:1000007; rev:1;)` | **On `kalii`:** `sudo nmap -n -sT -p 80 192.168.56.10` |

| **Rule 8** | `alert tcp any any -> $HOME_NET 21 (msg:"FTP traffic detected on port 21"; flow:to_server,established; sid:1000008; rev:1;)` | **1. On `debian1`:** `sudo nc -lvnp 21`<br>**2. On `kalii`:** `echo "USER anonymous" \| nc -nv 192.168.56.10 21` |

| **Rule 9** | `alert tcp any any -> $HOME_NET 23 (msg:"Telnet traffic detected on port 23"; flow:to_server,established; sid:1000009; rev:1;)` | **1. On `debian1`:** `sudo nc -lvnp 23`<br>**2. On `kalii`:** `echo "hello telnet" \| nc -nv 192.168.56.10 23` |

| **Rule 10** | `alert tcp any any -> $HOME_NET 445 (msg:"SMB traffic detected on port 445"; flow:to_server,established; sid:1000010; rev:1;)` | **1. On `debian1`:** `sudo nc -lvnp 445`<br>**2. On `kalii`:** `echo "hello SMB" \| nc -nv 192.168.56.10 445` |

| **Rule 11** | `alert tcp any any -> $HOME_NET 3389 (msg:"RDP traffic detected on port 3389"; flow:to_server,established; sid:1000011; rev:1;)` | **1. On `debian1`:** `sudo nc -lvnp 3389`<br>**2. On `kalii`:** `echo "hello RDP" \| nc -nv 192.168.56.10 3389` |

| **Rule 12** | `alert icmp any any -> $HOME_NET any (msg:"ICMP Echo Request detected"; itype:8; sid:1000012; rev:1;)` | **On `kalii`:** `ping -c 1 192.168.56.10` |

| **Rule 13** | `alert icmp any any -> $HOME_NET any (msg:"ICMP Destination Host Unreachable"; itype:3; icode:1; sid:1000013; rev:1;)` | **On `kalii`:** `sudo python3 -c 'import socket, struct; s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP); hdr = struct.pack("!BBHHH", 3, 1, 0, 0, 0); cs = (~sum(struct.unpack("!4H", hdr)) & 0xffff); s.sendto(struct.pack("!BBHHH", 3, 1, cs, 0, 0), ("192.168.56.10", 0))'` |

| **Rule 14** | `alert icmp any any -> $HOME_NET any (msg:"Packet size greater than 500 bytes"; dsize:>500; sid:1000014; rev:1;)` | **On `kalii`:** `ping -c 1 -s 600 192.168.56.10` |

| **Rule 15** | `alert http any any -> $HOME_NET any (msg:"HTTP HEAD request detected"; flow:to_server,established; http.method; content:"HEAD"; sid:1000015; rev:1;)` | **On `kalii`:** `curl -I 192.168.56.10` |

| **Rule 16** | `alert http any any -> $HOME_NET any (msg:"HTTP OPTIONS request detected"; flow:to_server,established; http.method; content:"OPTIONS"; sid:1000016; rev:1;)` | **On `kalii`:** `curl -X OPTIONS 192.168.56.10` |

| **Rule 17** | `alert http any any -> $HOME_NET any (msg:"HTTP TRACE request detected"; flow:to_server,established; http.method; content:"TRACE"; sid:1000017; rev:1;)` | **On `kalii`:** `curl -X TRACE 192.168.56.10` |

| **Rule 18** | `alert http any any -> $HOME_NET any (msg:"Access to /admin URI"; flow:to_server,established; http.uri; content:"/admin"; sid:1000018; rev:1;)` | **On `kalii`:** `curl 192.168.56.10/admin` |

| **Rule 19** | `alert http any any -> $HOME_NET any (msg:"HTTP request for .zip file"; flow:to_server,established; http.uri; content:".zip"; sid:1000019; rev:1;)` | **On `kalii`:** `curl 192.168.56.10/file.zip` |

| **Rule 20** | `alert http any any -> $HOME_NET any (msg:"HTTP request for .tar.gz archive"; flow:to_server,established; http.uri; content:".tar.gz"; sid:1000020; rev:1;)` | **On `kalii`:** `curl 192.168.56.10/file.tar.gz` |

| **Rule 21** | `alert http any any -> $HOME_NET any (msg:"Wget User-Agent detected"; flow:to_server,established; http.user_agent; content:"Wget"; nocase; sid:1000021; rev:1;)` | **On `kalii`:** `wget --max-redirect=0 -O /dev/null 192.168.56.10` |

| **Rule 22** | `alert dns any any -> $HOME_NET 53 (msg:"DNS query for test.local"; dns.query; content:"test.local"; sid:1000022; rev:1;)` | **On `kalii`:** `nslookup test.local 192.168.56.10` |

| **Rule 23** | `alert dns any any -> $HOME_NET 53 (msg:"DNS query to .xyz TLD"; dns.query; content:".xyz"; sid:1000023; rev:1;)` | **On `kalii`:** `nslookup evil.xyz 192.168.56.10` |

| **Rule 24** | `alert tcp any any -> $HOME_NET any (msg:"Lowercase password string detected"; flow:to_server,established; content:"password"; sid:1000024; rev:1;)` | **On `kalii`:** `curl -d "user=admin&pass=password" 192.168.56.10` |

| **Rule 25** | `alert tcp any any -> $HOME_NET any (msg:"Case-insensitive PASSWORD string detected"; flow:to_server,established; content:"PASSWORD"; nocase; sid:1000025; rev:1;)` | **On `kalii`:** `curl -d "user=admin&pass=PASSWORD" 192.168.56.10` |

| **Rule 26** | `alert http any any -> $HOME_NET any (msg:"Keyword in first 10 bytes of payload"; flow:to_server,established; http.uri; content:"admin"; depth:10; sid:1000026; rev:1;)` | **On `kalii`:** `curl 192.168.56.10/admin_config` |

| **Rule 27** | `alert http any any -> $HOME_NET any (msg:"URI contains config after 5-byte offset"; flow:to_server,established; http.uri; content:"config"; offset:5; sid:1000027; rev:1;)` | **On `kalii`:** `curl 192.168.56.10/admin_config` |

| **Rule 28** | `alert http any any -> $HOME_NET any (msg:"URI contains admin followed by config"; flow:to_server,established; http.uri; content:"admin"; content:"config"; distance:1; within:6; sid:1000028; rev:1;)` | **On `kalii`:** `curl 192.168.56.10/admin_config` |

| **Rule 29** | `alert http any any -> $HOME_NET any (msg:"URI with 5+ digit numeric ID"; flow:to_server,established; http.uri; pcre:"/[0-9]{5,}/"; sid:1000029; rev:1;)` | **On `kalii`:** `curl 192.168.56.10/user12345` |

| **Rule 30** | `alert icmp any any -> $HOME_NET any (msg:"Rate-limited ICMP ping alert"; itype:8; threshold:type limit, track by_src, count 1, seconds 10; sid:1000030; rev:1;)` | **On `kalii`:** `ping -c 5 192.168.56.10`  |

| **Rule 31** | `alert tcp any any -> $HOME_NET 8080 (msg:"Step 1: Login page visited"; flow:to_server,established; content:"/login"; flowbits:set,login_page; flowbits:noalert; sid:1000031; rev:1;)` | **1. On `debian1`:** `sudo nc -lvnp 8080`<br>**2. On `kalii`:** `(echo "GET /login HTTP/1.1"; sleep 1; echo "GET /dashboard HTTP/1.1") \| nc -nv 192.168.56.10 8080` |

| **Rule 32** | `alert tcp any any -> $HOME_NET 8080 (msg:"Step 2: Dashboard accessed after login"; flow:to_server,established; content:"/dashboard"; flowbits:isset,login_page; sid:1000032; rev:1;)` | **1. On `debian1`:** `sudo nc -lvnp 8080`<br>**2. On `kalii`:** `(echo "GET /login HTTP/1.1"; sleep 1; echo "GET /dashboard HTTP/1.1") \| nc -nv 192.168.56.10 8080` |

| **Rule 33** *(3-Rule Chain)* | **Stage 1 (`1000033`):** `alert tcp any any -> $HOME_NET 8080 (msg:"Stage 1: Recon detected"; flow:to_server,established; content:"/recon"; flowbits:set,stage1_recon; flowbits:noalert; sid:1000033; rev:1;)`<br>**Stage 2 (`1000034`):** `alert tcp any any -> $HOME_NET 8080 (msg:"Stage 2: Exploit detected after recon"; flow:to_server,established; content:"/exploit"; flowbits:isset,stage1_recon; flowbits:set,stage2_exploit; flowbits:noalert; sid:1000034; rev:1;)`<br>**Stage 3 (`1000035`):** `alert tcp any any -> $HOME_NET 8080 (msg:"Stage 3: Exfiltration detected after exploit"; flow:to_server,established; content:"/exfil"; flowbits:isset,stage2_exploit; sid:1000035; rev:1;)` | **1. On `debian1`:** `sudo nc -lvnp 8080`<br>**2. On `kalii`:** `(echo "GET /recon HTTP/1.1"; sleep 1; echo "GET /exploit HTTP/1.1"; sleep 1; echo "GET /exfil HTTP/1.1") \| nc -nv 192.168.56.10 8080` 
