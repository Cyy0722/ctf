#!/bin/bash
# one_gadget 2.1.1 portable launcher (内置 ruby 3.3.8)
# 用法: ./one_gadget.sh /lib/x86_64-linux-gnu/libc.so.6  [-l 2]
D="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
R="$D/ruby"
export LD_LIBRARY_PATH="$R/usr/lib/x86_64-linux-gnu:$LD_LIBRARY_PATH"
export RUBYLIB="$R/usr/lib/ruby/vendor_ruby:$R/usr/lib/ruby/3.3.0:$R/usr/lib/x86_64-linux-gnu/ruby/3.3.0${RUBYLIB:+:$RUBYLIB}"
export GEM_HOME="$D/gems"
export GEM_PATH="$GEM_HOME"
exec "$R/usr/bin/ruby3.3" "$D/gems/bin/one_gadget" "$@"
