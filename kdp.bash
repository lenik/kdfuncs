# bash completion for kdp

_kdp()
{
	local cur prev words cword
	_init_completion || return

	local cmds='login logout passphrase add remove ls use generate decode help'
	local global_opts='-c --console -i --interactive -t --tui -g --gui -p --passphrase --color -v --verbose -q --quiet -h --help --version'

	# Skip global options when finding the command word
	local cmd= i=1
	while [[ $i -lt $cword ]]; do
		case ${words[i]} in
		-c|--console|-i|--interactive|-t|--tui|-g|--gui|-v|--verbose|-q|--quiet)
			;;
		-p|--passphrase)
			;;
		--color|--color=*)
			;;
		-*)
			;;
		*)
			cmd=${words[i]}
			break
			;;
		esac
		i=$((i + 1))
	done

	if [[ -z $cmd ]]; then
		if [[ $cur == -* ]]; then
			COMPREPLY=($(compgen -W "$global_opts" -- "$cur"))
		elif [[ $prev == --color ]]; then
			COMPREPLY=($(compgen -W 'auto always never' -- "$cur"))
		else
			COMPREPLY=($(compgen -W "$cmds" -- "$cur"))
		fi
		return
	fi

	case $cmd in
	login)
		if [[ $cur == -* ]]; then
			COMPREPLY=($(compgen -W '-e --expire -w --timeout' -- "$cur"))
		fi
		;;
	add)
		case $prev in
		-c|--charset)
			COMPREPLY=($(compgen -W 'base32 bip39 base58 base62 base85 owasp95 32 39 58 62 85 95' -- "$cur"))
			;;
		-t|--type)
			COMPREPLY=($(compgen -W 'pbkdf2 argon2' -- "$cur"))
			;;
		*)
			if [[ $cur == -* ]]; then
				COMPREPLY=($(compgen -W '-c --charset -t --type -l --length -y --year -m --month -0 --none -A --alnum -a --alpha -u --uppercase -n --number -p --punct' -- "$cur"))
			fi
			;;
		esac
		;;
	generate)
		if [[ $cur == -* ]]; then
			COMPREPLY=($(compgen -W '-c --console -b --copy -s --selection -n --lookback' -- "$cur"))
		fi
		;;
	esac
}

complete -F _kdp kdp
