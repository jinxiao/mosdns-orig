#compdef mosdns-rust

_mosdns-rust() {
    local -a request reply choices
    local row directive
    request=("${words[@]:1:$((CURRENT - 2))}" "$PREFIX")
    # Zsh keeps the syntax quotes in words. Remove one quoting layer
    # from the argument array without evaluating the command line.
    request=("${(@Q)request}")
    reply=("${(@f)$(command mosdns-rust @REQUEST@ "${request[@]}" 2>/dev/null)}")
    directive=$reply[-1]
    for row in "${reply[@]:0:$(($#reply - 1))}"; do
        row=${row//:/\\:}
        choices+=("${row/$'\t'/:}")
    done
    if [[ $PREFIX == -*=* ]]; then
        compset -P '*='
    fi
    if (( $#choices )); then
        _describe 'mosdns-rust' choices && return 0
    fi
    [[ $directive == :0 ]] || return 1
    _files
}

if [[ $funcstack[1] == _mosdns-rust ]]; then
    _mosdns-rust "$@"
else
    compdef _mosdns-rust mosdns-rust
fi
