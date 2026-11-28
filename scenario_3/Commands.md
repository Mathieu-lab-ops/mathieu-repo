#### Usefull Commands

## Connect to Attacker, Server
- ssh -p 2223 osboxes@127.0.0.1
ssh -p 2223 student@127.0.0.1

## Copy keylogger
- scp -P 2223 keylogger student@192.168.56.1:/home/student/server/server_data/keylog


## Start python environment
- source venv/bin/activate
- python3 scenario_1/sc1.py

## GDB
- gdb -q -p "$PID"
- info proc mappings
- break *0x402720
- break *0x4027f4
- continue
- p/x $rbp
- info registers rbp rsp

## Normal message
- printf 'GET /data.txt HTTP/1.1\r\n\r\n' | nc 10.0.2.15 8080

## Test that works
curl -i -X POST \--data-binary "@test.txt" \http://10.0.2.15:8080/data.txt
curl -i http://10.0.2.15:8080/data.txt