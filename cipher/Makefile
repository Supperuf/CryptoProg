CXX ?= g++
CXXFLAGS ?= -std=c++17 -Wall -Wextra -O2
LDLIBS ?= -lcryptopp
TARGET = cipher

.PHONY: all clean
all: $(TARGET)

$(TARGET): main.cpp
	$(CXX) $(CXXFLAGS) $< -o $@ $(LDLIBS)

clean:
	rm -f $(TARGET) *.o
