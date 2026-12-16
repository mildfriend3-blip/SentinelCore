CXX := clang++
LLVM_CXXFLAGS := $(shell llvm-config --cxxflags)
LLVM_LDFLAGS := $(shell llvm-config --ldflags)
LLVM_LIBS := $(shell llvm-config --libs core passes support)

TARGET := libMirageCC.so
SRC := llvm-pass/MiragePass.cpp

all: $(TARGET)

$(TARGET): $(SRC)
	$(CXX) -shared -fPIC $(LLVM_CXXFLAGS) $(SRC) -o $(TARGET) $(LLVM_LDFLAGS) $(LLVM_LIBS)

clean:
	rm -f $(TARGET)
