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

## Objdump
- objdump -M intel -ds ./server_sc4 > dumpsc4

## Get range of PIE
- gdb ./server_sc4
- set pagination off
- set disable-randomization off
- starti
- info proc mappings

## PIE offsets
- python3 offsetsPIE.py

## Checks
- readelf -h ./server_sc4
-objdump -d ./server_sc4 | grep -A2 -B2 3597

## Program independent execution
- Offset stays the same, only base is different every time
- code pointer is a value that stores the address of executable code, such as a function or instruction.
- readelf -lW ./server_sc4

## Find pie_base with best_base
- nm -n ./server_sc4 | grep ' main$'
    - 0000000000003690 T main
- gdb ./server_sc4
    - (gdb) p/x &main
    - $1 = 0x555555557690

- Best_base already has the offset in it
- pointer & ~0xfff rounded out to pages 0x1000/0x2000 ...
- Trial and error found that 0x3000 worked