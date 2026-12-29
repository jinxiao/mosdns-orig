# Ask the completion protocol once per request. When no candidates
# were returned with directive :0, let Fish offer matching files.
function __@IDENT@_candidates
    set -l words (commandline -opc)
    set -l current (commandline -ct | string collect)
    set -l lines (command @PROGRAM@ @REQUEST@ $words[2..-1] "$current" 2>/dev/null)
    set -g __@IDENT@_choices
    if not set -q lines[1]
        return 1
    end
    set -l directive $lines[-1]
    set -e lines[-1]
    # The protocol returns only the value for a word containing '='.
    set -l flag (string match -r -- '^-[a-zA-Z-]*=' "$current")
    set -g __@IDENT@_choices "$flag"$lines
    test "$directive" = :4; or set -q lines[1]
end

complete -c @PROGRAM@ -e
complete -c @PROGRAM@ -f -n __@IDENT@_candidates -a '$__@IDENT@_choices'
