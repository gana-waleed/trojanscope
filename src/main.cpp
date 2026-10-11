// main.cpp - the trojanscope command-line tool: parse, analyse, report.
#include <fstream>
#include <functional>
#include <iostream>

#include "analyzer.h"
#include "bench_parser.h"
#include "cli.h"
#include "report.h"
#include "stopwatch.h"

namespace {

using namespace trojanscope;

// Exit codes, also documented in --help.
constexpr int kExitOk = 0;
constexpr int kExitInputError = 1;
constexpr int kExitUsageError = 2;

// Writes one optional report file; an empty path means "not requested".
bool writeReportFile(const std::string& path, const std::string& what,
                     const std::function<void(std::ostream&)>& writer) {
    if (path.empty()) {
        return true;
    }
    std::ofstream file(path);
    if (!file) {
        std::cerr << "trojanscope: cannot write " << what << " report to '" << path << "'\n";
        return false;
    }
    writer(file);
    file.close();
    if (!file) {
        std::cerr << "trojanscope: error while writing '" << path << "'\n";
        return false;
    }
    std::cout << "Wrote " << what << " report: " << path << "\n";
    return true;
}

}  // namespace

int main(int argc, char* argv[]) {
    CommandLine cli;
    try {
        cli = parseCommandLine(std::vector<std::string>(argv + 1, argv + argc));
    } catch (const UsageError& error) {
        std::cerr << "trojanscope: " << error.what() << "\nRun 'trojanscope --help' for usage.\n";
        return kExitUsageError;
    }
    if (cli.showHelp) {
        printUsage(std::cout);
        return kExitOk;
    }
    if (cli.showVersion) {
        std::cout << "trojanscope " << kVersion << "\n";
        return kExitOk;
    }

    const Stopwatch parseTimer;
    Netlist netlist;
    try {
        netlist = parseBenchFile(cli.inputPath);
    } catch (const NetlistError& error) {
        // Same shape as compiler diagnostics, so editors can jump to the line.
        std::cerr << cli.inputPath;
        if (error.line() > 0) {
            std::cerr << ":" << error.line();
        }
        std::cerr << ": error: " << error.message() << "\n";
        return kExitInputError;
    }
    const double parseSeconds = parseTimer.seconds();

    AnalysisReport report;
    try {
        report = analyzeNetlist(netlist, cli.analysis);
    } catch (const std::invalid_argument& error) {
        std::cerr << "trojanscope: " << error.what() << "\n";
        return kExitInputError;
    }
    report.timings.parse = parseSeconds;

    ReportContext context;
    context.sourceName = cli.inputPath;
    context.topCount = cli.topCount;
    writeConsoleReport(std::cout, report, context);

    bool ok = true;
    ok &= writeReportFile(cli.jsonPath, "JSON", [&](std::ostream& out) { writeJsonReport(out, report, context); });
    ok &= writeReportFile(cli.dotPath, "DOT", [&](std::ostream& out) { writeDotReport(out, report, context); });
    ok &= writeReportFile(cli.htmlPath, "HTML", [&](std::ostream& out) { writeHtmlReport(out, report, context); });
    return ok ? kExitOk : kExitInputError;
}
