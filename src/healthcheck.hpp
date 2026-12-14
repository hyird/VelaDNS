#pragma once

#include <cstdint>
#include <string>

namespace veladns {

// Executes the container healthcheck against 127.0.0.1:<metrics_port>/readyz
// and 127.0.0.1:<secure_port> (example.com A). Returns 0 on success, 1 on failure.
[[nodiscard]] int run_healthcheck(std::uint16_t metrics_port, std::uint16_t secure_port, std::string& error);

}  // namespace veladns
