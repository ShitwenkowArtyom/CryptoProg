CXX      = g++
CXXFLAGS = -Wall -Wextra -O2 -std=c++17
LDLIBS   = -lcryptopp

TARGET = cipher
SRC    = cipher.cpp

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(SRC)
	$(CXX) $(CXXFLAGS) -o $(TARGET) $(SRC) $(LDLIBS)

clean:
	rm -f $(TARGET) *.o
