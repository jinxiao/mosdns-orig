#compdef @PROGRAM@

_@PROGRAM@() {
    local -a request reply choices
    local row directive
    request=("${words[@]:1:$((CURRENT - 2))}" "$PREFIX")
    # Zsh keeps the syntax quotes in words. Remove one quoting layer
    # from the argument array without evaluating the command line.
    request=("${(@Q)request}")
    reply=("${(@f)$(command @PROGRAM@ @REQUEST@ "${request[@]}" 2>/dev/null)}")
    directive=$reply[-1]
    for row in "${reply[@]:0:$(($#reply - 1))}"; do
        row=${row//:/\\:}
        choices+=("${row/$'\t'/:}")
    done
    if [[ $PREFIX == -*=* ]]; then
        compset -P '*='
    fi
    if (( $#choices )); then
        _describe '@PROGRAM@' choices && return 0
    fi
    [[ $directive == :0 ]] || return 1
    _files
}

if [[ $funcstack[1] == _@PROGRAM@ ]]; then
    _@PROGRAM@ "$@"
else
    compdef _@PROGRAM@ @PROGRAM@
fi
