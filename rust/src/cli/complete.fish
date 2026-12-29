# Ask the completion protocol once per request. When no candidates
# were returned with directive :0, let Fish offer matching files.
function __mosdns_rust_candidates
    set -l words (commandline -opc)
    set -l current (commandline -ct | string collect)
    set -l lines (command mosdns-rust @REQUEST@ $words[2..-1] "$current" 2>/dev/null)
    set -g __mosdns_rust_choices
    if not set -q lines[1]
        return 1
    end
    set -l directive $lines[-1]
    set -e lines[-1]
    # The protocol returns only the value for a word containing '='.
    set -l flag (string match -r -- '^-[a-zA-Z-]*=' "$current")
    set -g __mosdns_rust_choices "$flag"$lines
    test "$directive" = :4; or set -q lines[1]
end

complete -c mosdns-rust -e
complete -c mosdns-rust -f -n __mosdns_rust_candidates -a '$__mosdns_rust_choices'
