#### Usefull Commands

## Connect to Attacker, Server
- ssh -p 2223 osboxes@127.0.0.1
ssh -p 2223 student@127.0.0.1

## Copy keylogger
- chmod 755 /home/student/server/server_data/keylog
- chmod 755 ./keylogger
- scp -P 2223 keylogger student@192.168.56.1:/home/student/server/server_data/keylog


## Start python environment
- source venv/bin/activate
- python3 scenario_1/sc1.py

## GDB
- gdb -q -p "$PID"
- break log_header
- continue
- info registers rbp
- x/s $rdi to see first argument

- info proc mappings
- break *0x402720
- break *0x4027f4
- continue
- p/x $rbp
- info registers rbp rsp

## Normal message
- printf 'GET /data.txt HTTP/1.1\r\n\r\n' | nc 10.0.2.15 8080
- printf 'GET /data.txt HTTP/1.1\r\nHost: localhost\r\n\r\n' | nc 127.0.0.1 8080

## Address Space LAyout Randomization
- Randomizes memory locations, including stack addresses

## Stack Canary
- A stack canary is a value placed near sensitive stack data to detect certain buffer overflows.

- If the canary is corrupted, the program normally terminates before returning from the vulnerable function.

## Postion Independent Executable
- allows the executable itself to be loaded at different base addresses.

- Without PIE, code addresses inside the executable are generally predictable

## Shellcode
- rax = 59 (syscall number)
- rdi = filename pointer
- rsi = argument array pointer
- rdx = environment array pointer