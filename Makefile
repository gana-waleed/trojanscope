# TrojanScope - build, test and example generation.
#
#   make            build build/trojanscope
#   make test       build and run the unit tests and the CLI smoke test
#   make asan       the same tests under AddressSanitizer + UndefinedBehaviorSanitizer
#   make examples   regenerate examples/ by running the tool (includes the benchmark)
#   make benchmark  only regenerate examples/benchmark.txt
#   make clean      remove build/

CXX      ?= g++
BUILD    ?= build
SANITIZE ?= 0

WARNINGS := -Wall -Wextra -Wpedantic
ifeq ($(SANITIZE),1)
  # -O1 keeps stack traces readable; no-recover turns every UB report into a failure.
  OPTFLAGS := -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all
  LDFLAGS  += -fsanitize=address,undefined
else
  OPTFLAGS := -O2
endif
CXXFLAGS := -std=c++17 $(OPTFLAGS) $(WARNINGS)
DEPFLAGS := -MMD -MP

APP       := $(BUILD)/trojanscope
TEST_BIN  := $(BUILD)/trojanscope_tests

CORE_SRC  := $(filter-out src/main.cpp,$(wildcard src/*.cpp))
TEST_SRC  := $(wildcard tests/*.cpp)
CORE_OBJ  := $(patsubst %.cpp,$(BUILD)/obj/%.o,$(CORE_SRC))
MAIN_OBJ  := $(BUILD)/obj/src/main.o
TEST_OBJ  := $(patsubst %.cpp,$(BUILD)/obj/%.o,$(TEST_SRC))

# Tests find the sample netlists through this absolute path.
TEST_DEFINES := -DTROJANSCOPE_SAMPLES_DIR='"$(abspath samples)"'

.PHONY: all test asan examples benchmark clean

all: $(APP)

$(APP): $(CORE_OBJ) $(MAIN_OBJ)
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDFLAGS)

$(TEST_BIN): $(CORE_OBJ) $(TEST_OBJ)
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDFLAGS)

$(BUILD)/obj/src/%.o: src/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(DEPFLAGS) -c $< -o $@

$(BUILD)/obj/tests/%.o: tests/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(DEPFLAGS) $(TEST_DEFINES) -Isrc -c $< -o $@

test: $(TEST_BIN) $(APP)
	./$(TEST_BIN)
	sh tests/cli_smoke_test.sh ./$(APP)

asan:
	$(MAKE) --no-print-directory BUILD=build/asan SANITIZE=1 test

examples: $(APP)
	@mkdir -p examples
	./$(APP) --top 12 --json examples/adder4_trojan.json --dot examples/adder4_trojan.dot \
	    --html examples/adder4_trojan.html samples/adder4_trojan.bench > examples/adder4_trojan.txt
	./$(APP) --html examples/c17.html samples/c17.bench > examples/c17.txt
	./$(APP) samples/adder4.bench > examples/adder4.txt
	python3 -m json.tool examples/adder4_trojan.json > /dev/null
	$(MAKE) --no-print-directory benchmark

benchmark: $(APP)
	python3 tools/benchmark.py --binary ./$(APP) --out examples/benchmark.txt

clean:
	rm -rf build

-include $(CORE_OBJ:.o=.d) $(MAIN_OBJ:.o=.d) $(TEST_OBJ:.o=.d)
