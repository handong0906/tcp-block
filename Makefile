CXX = g++
CXXFLAGS = -std=c++17
LDLIBS = -lpcap
TARGET = tcp-block

all: $(TARGET)

$(TARGET): main.cpp
	$(CXX) -o $(TARGET) main.cpp $(LDLIBS) $(CXXFLAGS)

clean: 
	rm -rf $(TARGET)
