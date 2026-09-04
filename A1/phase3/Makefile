.PHONY: all clean

CXX = g++
CXXFLAGS = -std=c++20 -Wall -Wextra -pedantic -ggdb -Iinclude -MMD -MP
LDFLAGS = -lcrypto

all: bin/server bin/client bin/mitm bin/tamper_test bin/pop_test

bin:
	mkdir -p bin

bin/%.o: src/%.cpp | bin
	$(CXX) $(CXXFLAGS) -c $< -o $@

bin/server: bin/server.o bin/crypto.o bin/dh.o bin/pki.o
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDFLAGS)

bin/client: bin/client.o bin/crypto.o bin/dh.o bin/pki.o
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDFLAGS)

bin/tamper_test: bin/tamper_test.o bin/crypto.o bin/dh.o
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDFLAGS)

bin/mitm: bin/mitm.o bin/crypto.o bin/dh.o
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDFLAGS)

bin/pop_test: bin/pop_test.o bin/crypto.o bin/dh.o bin/pki.o
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDFLAGS)

-include bin/*.d

clean:
	rm -f bin/server bin/client bin/tamper_test bin/mitm bin/*.o bin/*.d
