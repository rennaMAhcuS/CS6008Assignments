### Protocol Used:
* Each client initiates a TCP connection to server given server's IP address
  and port.
* Server waits for the client to send it's username in the format
  [len][username], it blocks for such an output
* Then the server checks if the username is already logged in, and depending on
  that sends an enum 1-byte ACK to client, regarding success/failure
* When client wants to send any request, the first byte should be request type,
  again an enum.
* So for `/who` request, it's RequestType::WHO, for message sending request
  it's [RequestType::MSG][dest_len][dest_username][msg_len][msg]
* Client doesn't receive any ACK regarding if the destination is online etc. if
  the destination is offline, message is just dropped by the server
* Similarly for each response, server sends it's first byte as the type which
  is an enum again.
* Eg. for `/who` response, it sends [ResponseType::WHO][#entries]<[#entry_len]
  [username]...>. For msg responses it's similar [ResponseType::MSG][src_len]
  [src_username][msg_len][msg]
* Both client and server are single threaded currently, using POSIX's `poll`
  API for IO between multiple sockets, and stdin (for clients)

### Interface
Here's how the interface looks:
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

### Topology
For the pcap whose screenshots we've attached, we used 3 fedora VMs on the same
network, with one VM (fedora-1) acting as server, and other two as clients.
The IP addresses were assigned by the VM manager (libvirt in my case):
* fedora-1 (192.168.122.208) - Server
* fedora-2 (192.168.122.66) - Client (awez)
* fedora-3 (192.168.122.47) - Client (mohana)

### Few known limitations
* The server just blocks for client input at some places, eg. waiting for
  username initially, potentially blocking the whole application, we could add
  a timeout, but this isn't much of a problem in our setup.
* When the client sends a message, it doesn't know if the message was received
  by the destination, it could've been dropped also. Only server can see which
  are blocked and which are received.
