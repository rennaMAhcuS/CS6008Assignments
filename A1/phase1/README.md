## Instructions
```bash
# to build
make

# run the server
./bin/server [ip] <port>

# run the clients
./bin/client <server-ip> <server-port> <username>
```

Then in the client you can use the commands given in the problem statement:

Example output:

```
❯ ./bin/client 127.0.0.1 8080 awez  
Connected to the server!
/who
Online: 
awez
mohana
@mohana hi
/chat mohana
hello mohana!
/quit
❯

# where from another terminal there's another client:
❯ ./bin/client 127.0.0.1 8080 mohana
Connected to the server!
Message from awez: 
'hi'
Message from awez: 
'hello mohana!'
❯

# and the server logs:
❯ ./bin/server 8080
got a client! 127.0.0.1:41518
'mohana' entered
got a client! 127.0.0.1:41532
'awez' entered
awez -> mohana
'hi'
awez -> mohana
'hello mohana!'
^C
❯

# if another client tries to take username mohana while the first one is online:
❯ ./bin/client 127.0.0.1 8080 mohana
Username already taken
Not connected to the server
❯

```

### Few edge cases:
* If a user isn't online, the server doesn't store any messages. For the
  message to be sent to another user, they must be online.
* An empty message will not get delivered (i.e "@mohana \n" will not send
  anything to mohana)
* There's no authentication for the client in this phase, anyone can take a
  username
