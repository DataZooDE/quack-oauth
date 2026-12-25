#pragma once

#include <stdexcept>

namespace quack_oauth {

// One level of a recursive walk over a parsed statement. DuckDB's parser accepts 50000 joins in one
// FROM, which would overflow the stack; its binder stops at 1000 levels too (max_expression_depth).
class Nesting {
public:
	explicit Nesting(int &depth) : depth_(depth) {
		if (++depth_ > 1000)
			throw std::runtime_error("statement is nested too deeply");
	}
	~Nesting() {
		--depth_;
	}

private:
	int &depth_;
};

} // namespace quack_oauth
