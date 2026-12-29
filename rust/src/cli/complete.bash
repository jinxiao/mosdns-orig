# Bash completion for mosdns-rust. Ask the installed command for the
# candidates so options, required values and aliases follow its parser.
_mosdns__rust() {
    local cur prev cword split name about width=0 columns=${COLUMNS:-80}
    local -a words descriptions
    COMPREPLY=()
    if declare -F _init_completion >/dev/null; then
        _init_completion -n =: || return
    else
        # Without bash-completion, Bash splits adjacent '=' and ':' into
        # separate words. Rejoin only contiguous pieces of the same argument.
        local remaining=${COMP_LINE-} j part separator previous=0
        words=("${COMP_WORDS[0]}")
        remaining=${remaining#*"${words[0]}"}
        cword=0
        for ((j=1; j<=COMP_CWORD; j++)); do
            part=${COMP_WORDS[j]-}
            # Bash passes only the text before the cursor in $2.
            if (( j == COMP_CWORD )); then part=${2-$part}; fi
            separator=0
            if [[ -n $part && $part != *[!=:]* ]]; then separator=1; fi
            if (( cword && (separator || previous) )) && [[ -n $part && $remaining == "$part"* ]]; then
                words[cword]+=$part
            else
                words[++cword]=$part
            fi
            remaining=${remaining#*"$part"}
            previous=$separator
        done
        cur=${words[cword]-}
    fi

    # Pass each word literally and omit arguments to the right of the cursor.
    words[cword]=$cur
    while IFS=$'\t' read -r name about; do
        case $name in
            :4) compopt +o default 2>/dev/null || :; break ;;
            :0) break ;;
            '') continue ;;
        esac
        COMPREPLY+=("$name")
        descriptions+=("$about")
        if (( ${#name} > width )); then width=${#name}; fi
    done < <(command mosdns-rust @REQUEST@ "${words[@]:1:cword}" 2>/dev/null)

    # A single result is inserted directly. Only decorate a list of choices.
    # Menu and insert-all completions insert the candidates verbatim.
    case ${COMP_TYPE-} in 37|42) return 0 ;; esac
    if (( ${#COMPREPLY[@]} > 1 )); then
        local i room pad
        for i in "${!COMPREPLY[@]}"; do
            about=${descriptions[i]}
            [[ -n $about ]] || continue
            name=${COMPREPLY[i]}
            pad=$width
            if (( columns - pad <= 12 )); then pad=${#name}; fi
            room=$((columns - pad - 4))
            (( room > 0 )) || continue
            if (( ${#about} > room )); then about="${about:0:room-1}…"; fi
            printf -v "COMPREPLY[$i]" '%-*s  (%s)' "$pad" "$name" "$about"
        done
    fi
    return 0
}
complete -o default -F _mosdns__rust mosdns-rust
