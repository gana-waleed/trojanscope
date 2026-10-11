// cli.h - command-line parsing, kept separate from main() so it can be tested.
#ifndef TROJANSCOPE_CLI_H
#define TROJANSCOPE_CLI_H

#include <cstddef>
#include <ostream>
#include <stdexcept>
#include <string>
#include <vector>

#include "analyzer.h"

namespace trojanscope {

struct CommandLine {
    std::string inputPath;
    AnalysisOptions analysis;
    std::size_t topCount = 10;
    std::string jsonPath;
    std::string dotPath;
    std::string htmlPath;
    bool showHelp = false;
    bool showVersion = false;
};

class UsageError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// 'args' excludes the program name. Accepts "--option value" and
// "--option=value". Throws UsageError with a readable message.
CommandLine parseCommandLine(const std::vector<std::string>& args);

void printUsage(std::ostream& out);

}  // namespace trojanscope

#endif  // TROJANSCOPE_CLI_H
