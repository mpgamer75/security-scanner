"""Render sample reports for the browser tests: samples.py REPO OUT_DIR"""
import sys, os
sys.path.insert(0, sys.argv[1]); out=sys.argv[2]; os.makedirs(out, exist_ok=True)
from report import render, mitre
from report.models import *
S=Severity
def f(t,s,h="10.0.0.5",p=443,c=(),src="nuclei",ev=None,**k): return Finding(title=t,severity=s,host=h,port=p,cves=list(c),source=src,template_id=k.pop("tid",None),evidence=ev or "[%s] evidence line\n  detail: value\n  path: /a/b"%t,**k)
F=[f("CVE-2021-44228",S.CRITICAL,c=["CVE-2021-44228"],p=8443,tid="CVE-2021-44228"),
 f("smb-vuln-ms17-010",S.CRITICAL,"10.0.0.9",445,["CVE-2017-0143","CVE-2017-0144","CVE-2017-0145","CVE-2017-0146"],"nmap-nse"),
 f("ssl-heartbleed",S.HIGH,c=["CVE-2014-0160"],src="nmap-nse"),
 f("Known CVEs for the detected version (unconfirmed)",S.HIGH,p=22,c=["CVE-20%02d-%d"%(10+i,10000+i) for i in range(14)],src="nmap-nse",cvss=8.1,tid="vulners"),
 f("exposed-git-config",S.MEDIUM),f("ssl-poodle",S.MEDIUM,c=["CVE-2014-3566"],src="nmap-nse"),
 f("/admin/: This might be interesting and has a very long description that a web scanner likes to produce, including https://very.long.host.example.com/path/that/does/not/break?param=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",S.MEDIUM,p=80,src="nikto"),
 f("The anti-clickjacking X-Frame-Options header is not present.",S.LOW,p=80,src="nikto"),f("Server banner",S.INFO,p=80,src="nikto"),f("tech-detect: <b>nginx</b>",S.INFO)]
mitre.tag_findings(F)
hosts=[Host(ip="10.0.0.5",services=[Service(port=p,name=n,version=v,host="10.0.0.5") for p,n,v in [(22,"ssh","OpenSSH 7.4"),(80,"http","nginx 1.14.0"),(443,"https","nginx 1.14.0"),(8443,"https-alt","Apache Tomcat/Coyote JSP engine 1.1")]]),
 Host(ip="10.0.0.9",services=[Service(port=p,name=n,version=v,host="10.0.0.9") for p,n,v in [(135,"msrpc",""),(445,"microsoft-ds","Windows Server 2008 R2"),(3389,"ms-wbt-server","")]])]
A=dict(target="10.0.0.0/24",url="https://app.example.com/",domain="example.com",engagement="ACME-2026-01",authorized_by="Jane Doe, CISO, ACME Corp")
def w(n,a): open(os.path.join(out,n),"w",encoding="utf-8").write(render.render_html(a))
as_=lambda: Assets(subdomains=["s%d.example.com"%i for i in range(24)],emails=["admin@example.com","it@example.com"],waf="Cloudflare")
w("rich.html",Assessment(hosts=hosts,findings=F,assets=as_(),gaps=[{"name":"Technology Detection (WhatWeb)","status":"tool not installed"},{"name":"UDP Critical Ports","status":"timed out"}],**A))
w("empty.html",Assessment(**A))
w("huge.html",Assessment(hosts=hosts,findings=[f("finding-%d"%i,S(i%5),"10.0.0.%d"%(i%250),i+1) for i in range(600)],assets=as_(),**A))
