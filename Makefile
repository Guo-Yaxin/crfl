CXX = g++
CXXFLAGS = -Wall  -Wextra -std=c++11 -I include 
LDFLAGS  = -lssl -lcrypto

all: crfls crflc

crfls: src/main_server.cpp src/crfls.cpp src/password.cpp src/tls_wrapper.cpp src/tun_device.cpp src/web_console.cpp
	$(CXX) $(CXXFLAGS) src/main_server.cpp src/crfls.cpp src/password.cpp src/tls_wrapper.cpp src/tun_device.cpp src/web_console.cpp -o crfls $(LDFLAGS)

crflc: src/main_client.cpp src/crflc.cpp src/password.cpp src/tls_wrapper.cpp src/tun_device.cpp
	$(CXX) $(CXXFLAGS) src/main_client.cpp src/crflc.cpp src/password.cpp src/tls_wrapper.cpp src/tun_device.cpp -o crflc $(LDFLAGS)

clean:
	rm -f crfls crflc

