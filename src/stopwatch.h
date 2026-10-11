// stopwatch.h - wall-clock timing for the performance numbers the tool reports.
#ifndef TROJANSCOPE_STOPWATCH_H
#define TROJANSCOPE_STOPWATCH_H

#include <chrono>

namespace trojanscope {

// steady_clock is used because it never jumps backwards (system_clock can,
// when the OS adjusts the time), which matters for honest measurements.
class Stopwatch {
public:
    Stopwatch() : start_(std::chrono::steady_clock::now()) {}

    double seconds() const {
        const auto elapsed = std::chrono::steady_clock::now() - start_;
        return std::chrono::duration<double>(elapsed).count();
    }

private:
    std::chrono::steady_clock::time_point start_;
};

}  // namespace trojanscope

#endif  // TROJANSCOPE_STOPWATCH_H
