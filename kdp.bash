# bash completion for kdp

_kdp()
{
	local cur prev words cword
	_init_completion || return

	local cmds='login logout passphrase add remove ls use generate decode help'

	if [[ $cword -eq 1 ]]; then
		if [[ $cur == -* ]]; then
			COMPREPLY=($(compgen -W '--verbose --quiet --help --version' -- "$cur"))
		else
			COMPREPLY=($(compgen -W "$cmds" -- "$cur"))
		fi
		return
	fi

	local cmd=${words[1]}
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
