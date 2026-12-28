#!/usr/bin/env python3
import requests
import sys
import os
import argparse
import re
import time 
import base64
import ipaddress
from dotenv import load_dotenv

class IOCChecker():
    def __init__(self,file,iocsave="ioc.txt",save="summary.txt",nofree=0,append=0):
        #环境变量密钥加载
        load_dotenv()
        VT_API_KEY=os.environ.get("VT_API_KEY")
        if not VT_API_KEY:
            print("未配置 VT_API_KEY，请检查 .env")
            sys.exit(1)
        #变量设置
        self.file=file
        self.savefile=save
        self.iocfile=iocsave
        self.appendflag = bool(append) 
        self.nofreeflag = bool(nofree) 
        self.limitcount=0 #免费API限速
        self.headers={"x-apikey":VT_API_KEY}#API请求header
        #IOC集合
        self.ips=set()
        self.urls=set()
        self.sha256s=set()
        self.domains=set()
        #保存文件初始覆盖
        if not self.appendflag:
            with open(self.savefile,"w") as f:
                pass

    def refang(self,content):
        """还原处理过的IOC并返回"""
        rules=[
            #hxxp--->http            
            #[://] (://) {://} ---> ://
            # (:) [:] {:} ---> :
            # (.) [.] {.} ---> .
            # (dot) [dot] {dot} ---> .
            # (@) [@] {@} ---> @
            # (at) [at] {at} ---> at
            (r"hxxp","http"),
            (r"\[://\]","://"),
            (r"\(://\)","://"),
            (r"\{://\}","://"),
            (r"\(:\)",":"),
            (r"\[:\]",":"),
            (r"\{:\}",":"),
            (r"\(\.\)","."),
            (r"\[\.\]","."),
            (r"\{\.\}","."),
            (r"\(dot\)","."),
            (r"\[dot\]","."),
            (r"\{dot\}","."),
            (r"\(@\)","@"),
            (r"\[@\]","@"),
            (r"\{@\}","@"),
            (r"\(at\)","@"),
            (r"\[at\]","@"),
            (r"\{at\}","@"),
        ]

        for pattern,repl in rules:
            text=re.sub(pattern,repl,content,flags=re.IGNORECASE)
        return text

    def load_ioc(self,pattern,content,set_name:set):
        """get_ioc辅助函数 将匹配到的IOC加载到集合"""
        result=re.findall(pattern,content)
        for res in result:
            set_name.add(res) 

    def check_ioc(self):
        """对正则提取到的ioc做过滤处理"""
        #IP内网判断
        self.ips = {ipaddress.ip_address(s) for s in self.ips}
        self.ips = {ip for ip in self.ips if not ip.is_private}

        #域名TLD判断
        try:
            with open("tld.txt","r",encoding="utf-8") as f:
                tld_list=[]
                for line in f:
                    tld_list.append(line.strip().lower())   #统一小写
                self.domains={domain for domain in self.domains if domain.rsplit(".", 1)[-1].lower() in tld_list}
        except FileNotFoundError:
            print("tld.txt白名单文件未找到 已跳过域名IOC过滤")
            return


    def get_ioc(self):
        """获取文件中的IOC"""
        ipsegment=r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)" #0-255 (250-255 200-249 100-199 0-99) 
        ip_re=rf"(?<![0-9\.]){ipsegment}\.{ipsegment}\.{ipsegment}\.{ipsegment}(?![0-9\.])"
        sha256_re=r"(?<![a-fA-F0-9])[a-fA-F0-9]{64}(?![a-fA-F0-9])"
        label = r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"   # 首尾不能是 -
        domain_re = re.compile(
        rf"(?:(?<=://)|(?<![a-zA-Z0-9.\-/]))"   # 前面要么是 ://，要么不是字母数字 . - /
        rf"(?:{label}\.)+[a-zA-Z]{{2,63}}"
        rf"(?![a-zA-Z0-9.\-])"                 # 后面不能接 . / 字母数字 -
        )
        url_re=r"https?://[^\s<>\"']*[^\s<>\"'.,;:!?)\]}]"  #URL不能用\s<>\"'.,;:!?结尾
        
        try:
            with open(self.file,'r',encoding='utf-8') as f:
                for line in f:
                    #refang替换
                    fangline=self.refang(line)
                    #正则匹配提取IOC
                    self.load_ioc(ip_re,fangline,self.ips)
                    self.load_ioc(sha256_re,fangline,self.sha256s)
                    self.load_ioc(domain_re,fangline,self.domains)
                    self.load_ioc(url_re,fangline,self.urls)
            #无IOC退出
            if not self.ips and not self.sha256s and not self.domains and not self.urls: # not>and>or
                print("未找到IOC 程序已退出")
                sys.exit(1)

            #IOC检查过滤
            self.check_ioc()

            print(f"提取到{len(self.domains)}个域名")
            print(f"提取到{len(self.sha256s)}个哈希")
            print(f"提取到{len(self.ips)}个ip")
            print(f"提取到{len(self.urls)}个url")
        except FileNotFoundError:
            print("IOC存放文件未找到 已退出")
            sys.exit(1)

    def limit_rate(self):
        """免费API限速 发送一次请求前调用"""
        if (self.nofreeflag==1):
            return
        print(f"当前1分钟已发送{self.limitcount}次")
        #1分钟超过4次 sleep60
        if(self.limitcount>=4):
            print("已触发限速 将等待1分钟")
            time.sleep(60)
            self.limitcount-=4
            print("限速已解除")
        self.limitcount+=1
        
    def save_print(self,content):
        """保存打印"""
        with open(self.savefile,"a",encoding="utf-8") as f:
            f.write(f"{content}\n")
            print(content)

    def save_ioc(self):
        """保存IOC"""
        with open(self.iocfile,"w",encoding="utf-8") as f:
            for ip in self.ips:
                f.write(f"{ip}\n") 
            for domain in self.domains:
                f.write(f"{domain}\n") 
            for url in self.urls:
                f.write(f"{url}\n")
            for sha256 in self.sha256s:
                f.write(f"{sha256}\n") 


    def query(self,url):
        """API请求封装"""
        try:
            self.limit_rate()
            res = requests.get(url, headers=self.headers, timeout=10)
        except requests.RequestException as e:
            self.save_print(f"请求失败 {url} {e}")
            return None
        return res

    def send_set(self,set_name:set,ioc_category,url_flag=False):
        """遍历集合里的内容发送"""
        baseurl="https://www.virustotal.com/api/v3"
        #遍历集合发请求
        for ioc in set_name:
            if url_flag: #url做base64处理
                base64ioc=base64.urlsafe_b64encode(ioc.encode()).decode().rstrip("=")
                res=self.query(url=f"{baseurl}/{ioc_category}/{base64ioc}") 
            else:
                res=self.query(url=f"{baseurl}/{ioc_category}/{ioc}")

        #异常处理
            if res is None:
                self.save_print(f"ioc:{ioc}")
                self.save_print("请求失败，已跳过")
                continue
            if res.status_code == 404:
                self.save_print(f"ioc:{ioc}")
                print(f"{res.text}")
                self.save_print("VT库无信息")
                continue
            elif res.status_code != 200:
                self.save_print(f"ioc:{ioc}")
                self.save_print(f"扫描时出现异常 HTTP状态码:{res.status_code} {res.text}")
                continue

        #结果保存打印
            stats = res.json()["data"]["attributes"]["last_analysis_stats"]
            self.save_print(f"ioc:{ioc}")
            self.save_print(f"恶意={stats['malicious']}  可疑={stats['suspicious']}  无害={stats['undetected']}")

    def api_check(self):
        """发送API请求获取结果"""
        #哈希
        self.send_set(self.sha256s,"files")
        #IP
        self.send_set(self.ips,"ip_address")
        #域名
        self.send_set(self.domains,"domains")
        #url
        self.send_set(self.urls,"urls")

    def main(self):
        print("开始运行")
        #获取IOC
        self.get_ioc()
        #API查询
        self.api_check()
        print("运行已结束")
        print(f"查询结果已保存到{self.savefile}")
        #IOC保存
        self.save_ioc()

if __name__=="__main__":
    parse=argparse.ArgumentParser(description="IOCChecker")
    parse.add_argument("-f","--file",required=True,help="选择提取IOC的文件 -f/--file ioc.txt")
    parse.add_argument("-s","--save",default="summary.txt",help="选择保存文件名 -s/--save summary.txt")
    parse.add_argument("-i","--iocsave",default="ioc.txt",help="选择ioc保存文件名 -i/--iocsave ioc.txt")
    parse.add_argument("--nofree",action="store_true",help="付费API解除免费限速 --nofree")
    parse.add_argument("--append",action="store_true",help="文件追加写 --append")
    args=parse.parse_args()
    IOCChecker(file=args.file,
               save=args.save,
               nofree=args.nofree,
               append=args.append,
               iocsave=args.iocsave).main()
