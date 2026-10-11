// cli.cpp - option parsing and the --help text.
#include "cli.h"

#include <cctype>
#include <cmath>
#include <limits>

#include "simulator.h"

namespace trojanscope {
namespace {

// A trillion vectors would take hours even at full speed; anything above
// that is almost certainly a typo, so it is rejected early.
constexpr std::uint64_t kMaxVectors = 1000000000000ULL;

std::uint64_t parseUnsigned(const std::string& text, const std::string& option) {
    if (text.empty() || text.size() > 20) {
        throw UsageError("invalid value '" + text + "' for " + option + " (expected a whole number)");
    }
    std::uint64_t value = 0;
    for (char c : text) {
        if (!std::isdigit(static_cast<unsigned char>(c))) {
            throw UsageError("invalid value '" + text + "' for " + option + " (expected a whole number)");
        }
        const std::uint64_t digit = static_cast<std::uint64_t>(c - '0');
        if (value > (std::numeric_limits<std::uint64_t>::max() - digit) / 10) {
            throw UsageError("value '" + text + "' for " + option + " is too large");
        }
        value = value * 10 + digit;
    }
    return value;
}

double parseProbability(const std::string& text, const std::string& option) {
    std::size_t used = 0;
    double value = 0.0;
    try {
        value = std::stod(text, &used);
    } catch (const std::exception&) {
        used = 0;
    }
    if (used == 0 || used != text.size() || !std::isfinite(value)) {
        throw UsageError("invalid value '" + text + "' for " + option + " (expected a number such as 0.01)");
    }
    return value;
}

bool takesValue(const std::string& option) {
    return option == "--vectors" || option == "--seed" || option == "--threshold" || option == "--top" ||
           option == "--json" || option == "--dot" || option == "--html";
}

void applyOption(CommandLine& cli, const std::string& option, const std::string& value) {
    if (option == "--vectors") {
        cli.analysis.vectorCount = parseUnsigned(value, option);
        if (cli.analysis.vectorCount == 0 || cli.analysis.vectorCount > kMaxVectors) {
            throw UsageError("--vectors must be between 1 and " + std::to_string(kMaxVectors));
        }
    } else if (option == "--seed") {
        cli.analysis.seed = parseUnsigned(value, option);
    } else if (option == "--threshold") {
        const double threshold = parseProbability(value, option);
        // Rarity is min(P1, P0), which can never exceed 0.5.
        if (threshold <= 0.0 || threshold > 0.5) {
            throw UsageError("--threshold must be in (0, 0.5], got " + value);
        }
        cli.analysis.detection.threshold = threshold;
    } else if (option == "--top") {
        cli.topCount = static_cast<std::size_t>(parseUnsigned(value, option));
        if (cli.topCount == 0) {
            throw UsageError("--top must be at least 1");
        }
    } else if (option == "--json") {
        cli.jsonPath = value;
    } else if (option == "--dot") {
        cli.dotPath = value;
    } else if (option == "--html") {
        cli.htmlPath = value;
    }
}

}  // namespace

CommandLine parseCommandLine(const std::vector<std::string>& args) {
    CommandLine cli;
    for (std::size_t i = 0; i < args.size(); ++i) {
        std::string arg = args[i];
        if (arg == "-h" || arg == "--help") {
            cli.showHelp = true;
            continue;
        }
        if (arg == "--version") {
            cli.showVersion = true;
            continue;
        }
        if (arg == "--exhaustive") {
            cli.analysis.exhaustive = true;
            continue;
        }
        if (arg.size() > 1 && arg[0] == '-') {
            std::string value;
            bool hasInlineValue = false;
            const std::size_t equals = arg.find('=');
            if (equals != std::string::npos) {
                value = arg.substr(equals + 1);
                arg = arg.substr(0, equals);
                hasInlineValue = true;
            }
            if (!takesValue(arg)) {
                throw UsageError("unknown option '" + arg + "'");
            }
            if (!hasInlineValue) {
                if (i + 1 >= args.size()) {
                    throw UsageError("option " + arg + " needs a value");
                }
                value = args[++i];
            }
            applyOption(cli, arg, value);
            continue;
        }
        if (!cli.inputPath.empty()) {
            throw UsageError("only one netlist file can be analysed at a time (got '" + cli.inputPath +
                             "' and '" + arg + "')");
        }
        cli.inputPath = arg;
    }
    if (cli.inputPath.empty() && !cli.showHelp && !cli.showVersion) {
        throw UsageError("no netlist file given");
    }
    return cli;
}

void printUsage(std::ostream& out) {
    out << "TrojanScope " << kVersion << " - find candidate hardware-trojan trigger nets in a\n"
        << "combinational gate-level netlist (ISCAS .bench format).\n\n"
        << "Usage: trojanscope [options] file.bench\n\n"
        << "Options:\n"
        << "  --vectors N      random input vectors to simulate (default 1000000)\n"
        << "  --seed S         random seed, for reproducible runs (default 1)\n"
        << "  --exhaustive     simulate all 2^n input vectors instead (exact; n <= "
        << kMaxExhaustiveInputs << ")\n"
        << "  --threshold T    flag nets whose rarity min(P1, P0) is below T (default 0.01)\n"
        << "  --top K          rows in the ranking table (default 10)\n"
        << "  --json FILE      write the full machine-readable report\n"
        << "  --dot FILE       write a Graphviz view with suspicious nets highlighted\n"
        << "  --html FILE      write a self-contained HTML report with a circuit drawing\n"
        << "  -h, --help       show this help\n"
        << "  --version        show the version\n\n"
        << "DFFs are handled with the full-scan assumption: a DFF output is a pseudo-primary\n"
        << "input and a DFF input is a pseudo-primary output.\n\n"
        << "Exit status: 0 analysis done, 1 input/output error, 2 bad command line.\n";
}

}  // namespace trojanscope
