# -*- encoding: utf-8 -*-
# stub: seccomp-tools 1.7.1 ruby lib
# stub: ext/ptrace/extconf.rb

Gem::Specification.new do |s|
  s.name = "seccomp-tools".freeze
  s.version = "1.7.1".freeze

  s.required_rubygems_version = Gem::Requirement.new(">= 0".freeze) if s.respond_to? :required_rubygems_version=
  s.metadata = { "bug_tracker_uri" => "https://github.com/david942j/seccomp-tools/issues", "documentation_uri" => "https://www.rubydoc.info/github/david942j/seccomp-tools/master", "homepage_uri" => "https://github.com/david942j/seccomp-tools", "rubygems_mfa_required" => "true", "source_code_uri" => "https://github.com/david942j/seccomp-tools" } if s.respond_to? :metadata=
  s.require_paths = ["lib".freeze]
  s.authors = ["david942j".freeze]
  s.date = "1980-01-02"
  s.description = "Provide useful tools to analyze seccomp rules.\nVisit https://github.com/david942j/seccomp-tools for more details.\n".freeze
  s.email = ["david942j@gmail.com".freeze]
  s.executables = ["seccomp-tools".freeze]
  s.extensions = ["ext/ptrace/extconf.rb".freeze]
  s.files = ["bin/seccomp-tools".freeze, "ext/ptrace/extconf.rb".freeze]
  s.licenses = ["MIT".freeze]
  s.required_ruby_version = Gem::Requirement.new(">= 3.1".freeze)
  s.rubygems_version = "3.6.9".freeze
  s.summary = "seccomp-tools".freeze

  s.installed_by_version = "3.6.7".freeze

  s.specification_version = 4

  s.add_development_dependency(%q<ostruct>.freeze, [">= 0".freeze])
  s.add_development_dependency(%q<rake>.freeze, ["~> 13.0".freeze])
  s.add_development_dependency(%q<rake-compiler>.freeze, ["~> 1.0".freeze])
  s.add_development_dependency(%q<rspec>.freeze, ["~> 3.9".freeze])
  s.add_development_dependency(%q<rubocop>.freeze, ["~> 1".freeze])
  s.add_development_dependency(%q<simplecov>.freeze, ["~> 1.0".freeze])
  s.add_development_dependency(%q<yard>.freeze, ["~> 0.9".freeze])
  s.add_runtime_dependency(%q<logger>.freeze, [">= 0".freeze])
  s.add_runtime_dependency(%q<racc>.freeze, ["~> 1.8".freeze])
end
