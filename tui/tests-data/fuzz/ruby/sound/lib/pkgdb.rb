# Reads the list of files of a package.
module Pkgdb
  # Returns the files that are listed in `text`.
  def self.parse_files(text)
    lines = text.split("\n")
    count = /\Afolders ([0-9]{1,10})\z/.match(lines.first.to_s)
    raise ArgumentError, "not a package list" unless count

    size = count[1].to_i
    raise ArgumentError, "the list of folders ends early" if size > lines.length - 1

    folders = lines[1, size]
    files = []
    at = size + 1
    while at < lines.length
      kind, rest = lines[at].split(" ", 2)
      at += 1
      case kind
      when "file"
        index, name = rest.to_s.split(" ", 2)
        raise ArgumentError, "there is no folder #{index}" unless index.to_s.match?(/\A[0-9]{1,9}\z/) && index.to_i < size

        files << (folders[index.to_i] + "/" + name.to_s)
      when "next"
        # Only forward, so that it ends.
        raise ArgumentError, "#{rest} is no line after this one" unless rest.to_s.match?(/\A[0-9]{1,9}\z/) && rest.to_i >= at

        at = rest.to_i
      when "owner"
        raise ArgumentError, "#{rest} is no name" unless rest.to_s.match?(/\A[a-z]+\z/)
      when nil
        next
      else
        raise ArgumentError, "the kind #{kind} is unknown"
      end
    end
    files
  end
end
