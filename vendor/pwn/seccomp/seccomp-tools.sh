#!/bin/sh
# seccomp-tools 1.7.1（自带 ruby + gem，不依赖系统 gem/ruby 与 /usr/local/bin）
#   ruby 复用 ../one_gadget/ruby；gem 在 ./gems（seccomp-tools-1.7.1 + racc-1.8.1）
D="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
R="$(CDPATH= cd -- "$D/../one_gadget/ruby" && pwd)"
export LD_LIBRARY_PATH="$R/usr/lib/x86_64-linux-gnu:$R/usr/lib/x86_64-linux-gnu/ruby/3.3.0${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export RUBYLIB="$R/usr/lib/ruby/vendor_ruby:$R/usr/lib/ruby/3.3.0:$R/usr/lib/x86_64-linux-gnu/ruby/3.3.0${RUBYLIB:+:$RUBYLIB}"
export GEM_HOME="$D/gems"
export GEM_PATH="$D/gems:$D/../one_gadget/gems"
exec "$R/usr/bin/ruby3.3" "$D/gems/gems/seccomp-tools-1.7.1/bin/seccomp-tools" "$@"
