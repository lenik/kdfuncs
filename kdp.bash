# bash completion for kdp

_kdp_users()
{
	local d
	for d in "$HOME"/.config/kdp/*/; do
		[[ -f $d/vault ]] || continue
		d=${d%/}
		printf '%s\n' "${d##*/}"
	done
}

_kdp_profiles()
{
	local user=$1 sess=${XDG_RUNTIME_DIR:-/run/user/$UID}/kdp/session
	if [[ -z $user && -r $sess ]]; then
		user=$(sed -n 's/^user=//p' "$sess")
	fi
	local vault=$HOME/.config/kdp/$user/vault
	[[ -n $user && -r $vault ]] || return
	sed -n 's/^\[\(profile\|key\):\(.*\)\]$/\2/p' "$vault"
}

_kdp_salts()
{
	local user=$1 root=${XDG_RUNTIME_DIR:-/run/user/$UID}/kdp
	if [[ -z $user && -r $root/session ]]; then
		user=$(sed -n 's/^user=//p' "$root/session")
	fi
	[[ -n $user && -r $root/salts/$user ]] && cat "$root/salts/$user"
}

_kdp_reply()
{
	local IFS=$'\n'
	COMPREPLY=($(compgen -W "$1" -- "$cur"))
}

_kdp()
{
	local cur prev words cword
	_init_completion || return

	local cmds='login logout status users passphrase add remove ls use generate decode help'
	local global_opts='-c --console -i --interactive -t --tui -g --gui -P --passphrase --passphrase-fd -Q --master-password --master-password-fd --color --color=auto --color=always --color=never -v --verbose -q --quiet -h --help --version'
	local help_opts='-h --help'

	# Skip global options when finding the command word
	local cmd= i=1 cmdpos=0
	while [[ $i -lt $cword ]]; do
		case ${words[i]} in
		-P|--passphrase|--passphrase-fd|-Q|--master-password|--master-password-fd)
			i=$((i + 1))
			;;
		--)
			return
			;;
		-*)
			;;
		*)
			cmd=${words[i]}
			cmdpos=$i
			break
			;;
		esac
		i=$((i + 1))
	done

	if [[ -z $cmd ]]; then
		case $prev in
		-P|--passphrase|--passphrase-fd|-Q|--master-password|--master-password-fd) return ;;
		esac
		if [[ $cur == -* ]]; then
			COMPREPLY=($(compgen -W "$global_opts" -- "$cur"))
		else
			COMPREPLY=($(compgen -W "$cmds" -- "$cur"))
		fi
		return
	fi

	[[ " $cmds " == *" $cmd "* ]] || return

	local user= opts=
	case $prev in
	-P|--passphrase|--passphrase-fd|-N|--new-passphrase|--new-passphrase-fd|-Q|--master-password|--master-password-fd|-r|--hint) return ;;
	esac

	case $cmd in
	login)
		opts='-P --passphrase --passphrase-fd -r --hint -e --expire -w --timeout'
		case $prev in
		-e|--expire) return ;;
		-w|--timeout)
			COMPREPLY=($(compgen -W '0 5m 15m 30m 1h 2h 8h 1d' -- "$cur"))
			return
			;;
		esac
		if [[ $cur != -* ]]; then
			_kdp_reply "$(_kdp_users)"
			return
		fi
		;;
	passphrase)
		opts='-N --new-passphrase --new-passphrase-fd -r --hint'
		;;
	add)
		opts='-c --charset -t --type -l --length -y --year --no-year -m --month --no-month -0 --none -A --alnum -a --alpha -u --uppercase -n --number -p --punct -P --passphrase --passphrase-fd -Q --master-password --master-password-fd --legacy --kdf-version -r --hint'
		case $prev in
		-c|--charset)
			COMPREPLY=($(compgen -W 'base32 bip39 base58 base62 base85 owasp95 32 39 58 62 85 95' -- "$cur"))
			return
			;;
		-t|--type)
			COMPREPLY=($(compgen -W 'pbkdf2 argon2' -- "$cur"))
			return
			;;
		-l|--length) return ;;
		--kdf-version)
			COMPREPLY=($(compgen -W '1 2 3' -- "$cur"))
			return
			;;
		esac
		if [[ $cur != -* ]]; then
			_kdp_reply "$(_kdp_profiles)"
			return
		fi
		;;
	remove|use)
		opts='-P --passphrase --passphrase-fd'
		[[ $cmd == remove ]] && opts+=' -f --force'
		if [[ $cur != -* ]]; then
			_kdp_reply "$(_kdp_profiles)"
			return
		fi
		;;
	ls)
		opts='-P --passphrase --passphrase-fd'
		;;
	generate)
		opts='-c --console -b --copy -s --selection -n --lookback -u --user -P --passphrase --passphrase-fd -p --profile -Q --master-password --master-password-fd'
		for ((i = cmdpos + 1; i < cword - 1; i++)); do
			case ${words[i]} in
			-u|--user) user=${words[i + 1]} ;;
			--user=*) user=${words[i]#--user=} ;;
			esac
		done
		case $prev in
		-u|--user)
			_kdp_reply "$(_kdp_users)"
			return
			;;
		-p|--profile)
			_kdp_reply "$(_kdp_profiles "$user")"
			return
			;;
		-n|--lookback) return ;;
		esac
		if [[ $cur != -* ]]; then
			_kdp_reply "$(_kdp_salts "$user")"
			return
		fi
		;;
	help)
		COMPREPLY=($(compgen -W "$cmds" -- "$cur"))
		return
		;;
	esac

	if [[ $cur == -* ]]; then
		COMPREPLY=($(compgen -W "$opts $help_opts" -- "$cur"))
	fi
}

complete -F _kdp kdp
