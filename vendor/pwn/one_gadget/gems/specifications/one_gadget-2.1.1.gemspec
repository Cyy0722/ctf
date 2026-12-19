# -*- encoding: utf-8 -*-
# stub: one_gadget 2.1.1 ruby lib

Gem::Specification.new do |s|
  s.name = "one_gadget".freeze
  s.version = "2.1.1".freeze

  s.required_rubygems_version = Gem::Requirement.new(">= 0".freeze) if s.respond_to? :required_rubygems_version=
  s.metadata = { "bug_tracker_uri" => "https://github.com/david942j/one_gadget/issues", "changelog_uri" => "https://github.com/david942j/one_gadget/blob/master/CHANGELOG.md", "documentation_uri" => "https://www.rubydoc.info/github/david942j/one_gadget/master", "homepage_uri" => "https://github.com/david942j/one_gadget", "rubygems_mfa_required" => "true", "source_code_uri" => "https://github.com/david942j/one_gadget" } if s.respond_to? :metadata=
  s.require_paths = ["lib".freeze]
  s.authors = ["david942j".freeze]
  s.date = "1980-01-02"
  s.description = "  When playing ctf pwn challenges we usually needs the one-gadget of execve('/bin/sh', NULL, NULL).\n\n  This gem provides such gadget finder, no need to use IDA-pro every time like a fool :p.\n\n  Typing `one_gadget /path/to/libc` in terminal and having fun!\n".freeze
  s.email = ["david942j@gmail.com".freeze]
  s.executables = ["one_gadget".freeze]
  s.files = ["bin/one_gadget".freeze]
  s.homepage = "https://github.com/david942j/one_gadget".freeze
  s.licenses = ["MIT".freeze]
  s.required_ruby_version = Gem::Requirement.new(">= 3.3".freeze)
  s.rubygems_version = "3.6.9".freeze
  s.summary = "one_gadget".freeze

  s.installed_by_version = "3.6.7".freeze

  s.specification_version = 4

  s.add_runtime_dependency(%q<elftools>.freeze, [">= 2.2.0".freeze, "< 3.0.0".freeze])
  s.add_runtime_dependency(%q<logger>.freeze, [">= 0".freeze])
  s.add_development_dependency(%q<rake>.freeze, ["~> 13.0".freeze])
  s.add_development_dependency(%q<rspec>.freeze, ["~> 3.7".freeze])
  s.add_development_dependency(%q<rubocop>.freeze, ["~> 1.0".freeze])
  s.add_development_dependency(%q<simplecov>.freeze, ["~> 1.0".freeze])
  s.add_development_dependency(%q<yard>.freeze, ["~> 0.9".freeze])
end
