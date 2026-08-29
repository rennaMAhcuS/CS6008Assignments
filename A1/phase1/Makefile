.PHONY: all clean

CXX = g++
CXXFLAGS = -std=c++20 -Wall -Wextra -pedantic -ggdb -Iinclude -MMD -MP

all: bin/server bin/client

bin:
	mkdir -p bin

bin/server: src/server.cpp | bin
	$(CXX) $(CXXFLAGS) $< -o $@

bin/client: src/client.cpp | bin
	$(CXX) $(CXXFLAGS) $< -o $@

-include src/*.d

clean:
	rm -f bin/server bin/client bin/*.d
