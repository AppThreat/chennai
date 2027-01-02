# Gives inputs to the `fuzz` method of a harness, with nothing but Ruby itself.
#
#   ruby driver.rb HARNESS FILE...    each file once
#   ruby driver.rb HARNESS --serve    the path of a file on each line of standard input, and the lines of
#                                     the code that it reached into the pipe CHENNAI_ANSWERS
#
# An error that a reader raises is its answer to a damaged file. A NoMethodError, a TypeError and the like
# are not meant, unless the code itself raises them, and so is what an input must not do: run a command or
# give an option to one, or name a file outside of the project or a host.

module Chennai
  MARK = "chennai-mark"
  ROOTS = %w[/tmp /work/src /work/target /proc /dev].freeze
  DEFECTS = [
    NameError, TypeError, IndexError, ZeroDivisionError, FloatDomainError, FrozenError, LocalJumpError, NoMemoryError,
    SystemStackError, NoMatchingPatternError, FiberError, ThreadError, Regexp::TimeoutError
  ].freeze

  class CheckFailed < StandardError; end

  class << self
    attr_accessor :seen
  end

  module_function

  def say(text)
    $stderr.write("#{text}\n")
    $stderr.flush
  end

  def stack(locations)
    own = (locations || []).reject { |l| l.path == __FILE__ || l.path.to_s.start_with?("<internal:") }
    own.first(40).map { |l| [l.label.to_s.sub(/\A(?:block|rescue|ensure)(?: \(\d+ levels\))? in /, ""), l.absolute_path || l.path, l.lineno] }
  end

  # The write that went past a limit of the container, also where the reader made another error of it.
  def full_disk(error)
    8.times do
      return error if error.nil? || error.is_a?(Errno::EFBIG) || error.is_a?(Errno::ENOSPC)

      error = error.cause
    end
    nil
  end

  def defect?(error)
    return true if error.is_a?(CheckFailed)
    return false if error.is_a?(KeyError) || error.is_a?(StopIteration) || DEFECTS.none? { |kind| error.is_a?(kind) }

    # An error that the code makes itself is its answer.
    _, file, line = stack(error.backtrace_locations).first
    return true unless file && File.file?(file)

    !File.foreach(file, encoding: "BINARY").first(line).last.to_s.match?(/\braise\b/n)
  end

  def print_stack(stack)
    stack.map { |name, file, line| "    at #{name} (#{file}:#{line})" }.join("\n")
  end

  def report(error)
    first = error.is_a?(CheckFailed) ? "CHECK FAILED: #{error.message}" : "#{error.class}: #{error.message}"
    first = first.scrub.lines.first.to_s.chomp[0, 400]
    say("Uncaught #{first}\n#{print_stack(stack(error.backtrace_locations))}\n\nchennai driver")
  end

  def ran
    File.delete("/tmp/.chennai/ran")
    CheckFailed.new("the input gets a command executed: the program #{MARK} ran")
  rescue SystemCallError
    nil
  end

  def short(text)
    text.to_s.scrub[0, 120].dump
  end

  def note(what)
    return if Chennai.seen

    caller = caller_locations.find { |l| l.path != __FILE__ && l.absolute_path.to_s.start_with?("/work/") }
    # What a harness does itself, such as laying out the files of an input, is not done by the project.
    return if caller.nil? || caller.absolute_path.start_with?("/work/target/")

    raise CheckFailed, what
  rescue CheckFailed => e
    Chennai.seen = e
  end

  def outside?(path)
    path = path.respond_to?(:to_path) ? path.to_path : path
    return false unless path.is_a?(String) && path.include?(MARK) && !path.include?("\0")

    at = File.expand_path(path)
    ROOTS.none? { |root| at == root || at.start_with?("#{root}/") }
  end

  def look_at_command(args)
    args = args.drop(1) if args.first.is_a?(Hash)
    args = args.reject { |a| a.is_a?(Hash) }
    # One text goes to a shell, which really runs what the input puts there.
    return if args.length < 2

    program = Array(args.first).first.to_s
    note("the input names the program that is started: #{short(program)}") if File.basename(program).include?(MARK)
    option = args.drop(1).take_while { |a| a != "--" }.find { |a| a.to_s.start_with?("--#{MARK}") }
    note("the input gives an option to the program #{short(program)}: #{short(option)}") if option
  end

  # Look at what a method is given before it does its work.
  def before(on, names, &look)
    wrapped = Module.new do
      names.each do |name|
        define_method(name) do |*args, **options, &block|
          look.call(name, args)
          options.empty? ? super(*args, &block) : super(*args, **options, &block)
        end
      end
    end
    on.prepend(wrapped)
  end

  def watch
    file = lambda do |name, args|
      paths = %i[rename link symlink].include?(name) ? args.first(2) : args.first(1)
      path = paths.find { |p| outside?(p) }
      next unless path

      mode = args[1].is_a?(String) && name != :write ? args[1] : ""
      changes = !%i[open new read readlines foreach binread entries children glob].include?(name) || mode.match?(/[wa+]/)
      note("the input gets a file outside of the project #{changes ? "changed" : "read"}: #{short(path)}")
    end
    before(File.singleton_class, %i[open new delete unlink rename link symlink], &file)
    before(IO.singleton_class, %i[read readlines foreach binread write binwrite], &file)
    before(Dir.singleton_class, %i[mkdir rmdir unlink entries children], &file)
    command = ->(_name, args) { look_at_command(args) }
    before(Process.singleton_class, %i[spawn], &command)
    before(Kernel.singleton_class, %i[system spawn exec], &command)
    before(Object, %i[system spawn exec], &command)
    before(Object, %i[open]) { |name, args| file.call(name, args) unless args.first.to_s.start_with?("|") }
    before(IO.singleton_class, %i[popen]) { |_, args| look_at_command(Array(args.find { |a| a.is_a?(Array) })) }
    require "socket"
    host = ->(_name, args) { note("the input names the host that is asked: #{short(args.first)}") if args.first.to_s.include?(MARK) }
    before(TCPSocket.singleton_class, %i[new open], &host)
    before(Socket.singleton_class, %i[tcp getaddrinfo], &host)
    before(Addrinfo.singleton_class, %i[getaddrinfo tcp], &host)
  end

  def load_harness(harness)
    ENV.fetch("CHENNAI_PATH", "").split(":").reverse_each { |folder| $LOAD_PATH.unshift(folder) unless folder.empty? }
    main = TOPLEVEL_BINDING.receiver
    load(harness)
    raise LoadError, "#{harness} has no method 'fuzz'" unless main.respond_to?(:fuzz, true)

    ->(data, path) { main.send(:fuzz, data, path) }
  end

  # Returns the defect that an input shows, or nil.
  def once(fuzz, path, tells)
    data = File.binread(path)
    # Most readers take text, and the harness can take the bytes of it.
    data.force_encoding(Encoding::UTF_8)
    Chennai.seen = nil
    found = nil
    begin
      fuzz.call(data, path)
    rescue SystemExit => e
      say("refused: it ended with status #{e.status}") if tells && !e.success?
    rescue SignalException
      raise
    rescue Exception => e # rubocop:disable Lint/RescueException
      if (full = full_disk(e))
        found = full
      elsif defect?(e)
        found = e
      elsif tells
        say("refused: #{e.class}: #{e.message.to_s.scrub[0, 300]}")
      end
    end
    ran || Chennai.seen || found
  end

  def serve(harness)
    answers = File.open(ENV.fetch("CHENNAI_ANSWERS"), "w")
    answers.sync = true
    answer = ->(*parts) { answers.write("#{parts.map { |p| p.to_s.scrub.tr("\t\n", "  ") }.join("\t")}\n") }
    require "coverage"
    Coverage.setup(lines: true, branches: true)
    Coverage.resume
    begin
      fuzz = load_harness(harness)
    rescue Exception => e # rubocop:disable Lint/RescueException
      answer.call("no #{e.class}: #{e.message}")
      raise
    end
    watch
    known = {}
    # The numbers of Ruby count up, and only what was never reached before is told.
    reached = lambda do
      out = []
      Coverage.peek_result.each do |file, seen|
        next unless file.start_with?("/work/src/", "/work/packages/")

        seen[:lines].each_with_index do |count, n|
          next if count.nil? || count.zero? || known[place = [file, n]]

          known[place] = true
          out << "#{file}:#{n + 1}"
        end
        seen[:branches].each do |from, ways|
          ways.each do |way, count|
            next if count.zero? || known[place = [file, from[1], way[1]]]

            known[place] = true
            out << "#{file}:#{from[2]}:#{way[0]}#{way[1]}"
          end
        end
      end
      out
    end
    reached.call
    answer.call("ready")
    $stdin.each_line(chomp: true) do |path|
      error = once(fuzz, path, false)
      if error.nil?
        answer.call("ok", *reached.call)
      else
        way = stack(error.backtrace_locations).first(3).map { |name, _, line| "#{name}:#{line}" }
        answer.call("fail", "#{error.class}|#{way.empty? ? error.message : way.join("|")}", *reached.call)
      end
    end
  end

  def main
    harness, *rest = ARGV
    ARGV.clear
    # It says where the program is, also in a regular expression.
    main = Thread.current
    Signal.trap("QUIT") { say("Still running:\n#{print_stack(stack(main.backtrace_locations))}") }
    return serve(harness) if rest.first == "--serve"

    fuzz = load_harness(harness)
    watch
    rest.each do |path|
      say("Running: #{path}")
      error = once(fuzz, path, true)
      $stdout.flush
      next unless error

      report(error)
      exit!(70)
    end
  end
end

# For a harness that checks something itself.
def check(good, what)
  raise Chennai::CheckFailed, what unless good
end

Chennai.main
