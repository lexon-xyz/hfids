# hfids

IDS with chunk-parallel pattern matching. Runs on Windows 10/11 or Windows Server (64-bit), with nothing to install.

## Get it

Either clone the repo:

```
git clone https://github.com/lexon-xyz/hfids.git
```

or download the zip: **https://lexon-xyz.github.io/hfids**

## Start

Double-click `START-HFIDS.bat`. The dashboard opens at http://localhost:8080. Full instructions: [HOW-TO-RUN.txt](HOW-TO-RUN.txt).

After a clone, the first start takes a little longer: GitHub does not accept files over 100 MB, so `largeFiles.pcap` and `bigFlows.pcap` are stored compressed in `data/pcaps` (bigFlows also split into parts). `START-HFIDS.bat` unpacks them once, automatically.
