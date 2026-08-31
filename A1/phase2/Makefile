.PHONY: all clean

CXX = g++
CXXFLAGS = -std=c++20 -Wall -Wextra -pedantic -ggdb -Iinclude -MMD -MP
LDFLAGS = -lcrypto

all: bin/server bin/client

bin:
	mkdir -p bin

bin/server: src/server.cpp src/crypto.cpp src/dh.cpp | bin
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDFLAGS) 

bin/client: src/client.cpp src/crypto.cpp src/dh.cpp | bin
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDFLAGS) 

-include bin/*.d

clean:
	rm -f bin/server bin/client bin/*.d
