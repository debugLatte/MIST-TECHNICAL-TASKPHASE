**1. Split-piping stderr and stdout**
```
Connected!
hacker@piping~split-piping-stderr-and-stdout:~$ /challenge/hack > >(/challenge/planet) 2> >(/challenge/the)
Congratulations, you have learned a redirection technique that even experts
struggle with! Here is your flag:
pwn.college{YKASMILVxWL8gbEipiI7FLiESt1.dFDNwYDLwQDO0czW}
```
**2. Multiple Globs**
```
hacker@globbing~multiple-globs:~$ cd /challenge/files
hacker@globbing~multiple-globs:/challenge/files$ /challenge/run *p*
You got it! Here is your flag!
pwn.college{MCEYPLwDui5tzacm5kbS8TBN19a.QXycTO2EDLwQDO0czW}
```
**3.Snooping on configurations**
```
hacker@shenanigans~snooping-on-configurations:~$ cat /home/zardus/.bashrc
# ~/.bashrc: executed by bash(1) for non-login shells.
# see /usr/share/doc/bash/examples/startup-files (in the package bash-doc)
# for examples

# If not running interactively, don't do anything
case $- in
    *i*) ;;
      *) return;;
esac

# don't put duplicate lines or lines starting with space in the history.
# See bash(1) for more options
HISTCONTROL=ignoreboth

# append to the history file, don't overwrite it
shopt -s histappend

# for setting history length see HISTSIZE and HISTFILESIZE in bash(1)
HISTSIZE=1000
HISTFILESIZE=2000

# check the window size after each command and, if necessary,
# update the values of LINES and COLUMNS.
shopt -s checkwinsize

# If set, the pattern "**" used in a pathname expansion context will
# match all files and zero or more directories and subdirectories.
#shopt -s globstar

# make less more friendly for non-text input files, see lesspipe(1)
[ -x /usr/bin/lesspipe ] && eval "$(SHELL=/bin/sh lesspipe)"

# set variable identifying the chroot you work in (used in the prompt below)
if [ -z "${debian_chroot:-}" ] && [ -r /etc/debian_chroot ]; then
    debian_chroot=$(cat /etc/debian_chroot)
fi

# set a fancy prompt (non-color, unless we know we "want" color)
case "$TERM" in
    xterm-color|*-256color) color_prompt=yes;;
esac

# uncomment for a colored prompt, if the terminal has the capability; turned
# off by default to not distract the user: the focus in a terminal window
# should be on the output of commands, not on the prompt
#force_color_prompt=yes

if [ -n "$force_color_prompt" ]; then
    if [ -x /usr/bin/tput ] && tput setaf 1 >&/dev/null; then
        # We have color support; assume it's compliant with Ecma-48
        # (ISO/IEC-6429). (Lack of such support is extremely rare, and such
        # a case would tend to support setf rather than setaf.)
        color_prompt=yes
    else
        color_prompt=
    fi
fi

if [ "$color_prompt" = yes ]; then
    PS1='${debian_chroot:+($debian_chroot)}\[\033[01;32m\]\u@\h\[\033[00m\]:\[\033[01;34m\]\w\[\033[00m\]\$ '
else
    PS1='${debian_chroot:+($debian_chroot)}\u@\h:\w\$ '
fi
unset color_prompt force_color_prompt

# If this is an xterm set the title to user@host:dir
case "$TERM" in
xterm*|rxvt*)
    PS1="\[\e]0;${debian_chroot:+($debian_chroot)}\u@\h: \w\a\]$PS1"
    ;;
*)
    ;;
esac

# enable color support of ls and also add handy aliases
if [ -x /usr/bin/dircolors ]; then
    test -r ~/.dircolors && eval "$(dircolors -b ~/.dircolors)" || eval "$(dircolors -b)"
    alias ls='ls --color=auto'
    #alias dir='dir --color=auto'
    #alias vdir='vdir --color=auto'

    alias grep='grep --color=auto'
    alias fgrep='fgrep --color=auto'
    alias egrep='egrep --color=auto'
fi

# colored GCC warnings and errors
#export GCC_COLORS='error=01;31:warning=01;35:note=01;36:caret=01;32:locus=01:quote=01'

# some more ls aliases
alias ll='ls -alF'
alias la='ls -A'
alias l='ls -CF'

# Add an "alert" alias for long running commands.  Use like so:
#   sleep 10; alert
alias alert='notify-send --urgency=low -i "$([ $? = 0 ] && echo terminal || echo error)" "$(history|tail -n1|sed -e '\''s/^\s*[0-9]\+\s*//;s/[;&|]\s*alert$//'\'')"'

# Alias definitions.
# You may want to put all your additions into a separate file like
# ~/.bash_aliases, instead of adding them here directly.
# See /usr/share/doc/bash-doc/examples in the bash-doc package.

if [ -f ~/.bash_aliases ]; then
    . ~/.bash_aliases
fi

# enable programmable completion features (you don't need to enable
# this, if it's already enabled in /etc/bash.bashrc and /etc/profile
# sources /etc/bash.bashrc).
if ! shopt -oq posix; then
  if [ -f /usr/share/bash-completion/bash_completion ]; then
    . /usr/share/bash-completion/bash_completion
  elif [ -f /etc/bash_completion ]; then
    . /etc/bash_completion
  fi
fi
FLAG_GETTER_API_KEY=sk-576713850
hacker@shenanigans~snooping-on-configurations:~$ flag_getter --key sk-576713850
Correct API key! Do you want me to print the flag (y/n)?
y
pwn.college{4866gowV2PQsnBfLpqjreSsjDSK.QXyQTM3EDLwQDO0czW}
```

**3.Cryptography
 3.1 Development
  Make a small python script for Hill Cipher, Encryption and Decryption and  an option to brute force it with known block size-(2x)**
```
import numpy as np
import sys
ALPHABET_SIZE = 26

class HillCipher:
    def init(self, key):
        self.key = np.array(key)
        self.block_size = self.key.shape[0]

        if self.key.shape[0] != self.key.shape[1]:
            raise ValueError("The key has to be a square matrix.")

        self.determinant = int(np.round(np.linalg.det(self.key))) % ALPHABET_SIZE
        
        try:
           self.mod_inv_det = pow(self.determinant, -1, ALPHABET_SIZE)
        except ValueError:
            raise ValueError(f"The key's determinant ({self.determinant}) is not invertible mod {ALPHABET_SIZE}. This key won't work for decryption.")

        self.inverse_key = self._create_inverse_key()

    def _create_inverse_key(self):
        adjugate = np.round(self.determinant * np.linalg.inv(self.key)).astype(int)
        
       inverse_matrix = (self.mod_inv_det * adjugate) % ALPHABET_SIZE
        return inverse_matrix

    def _prepare_text(self, text):
        text = ''.join(filter(str.isalpha, text.upper()))

        remainder = len(text) % self.block_size
        if remainder != 0:
            text += 'X' * (self.block_size - remainder)

        vectors = []
        for i in range(0, len(text), self.block_size):
            block = text[i:i+self.block_size]
            vector = [ord(char) - ord('A') for char in block]
            vectors.append(np.array(vector))
            
        return vectors

    def _vectors_to_text(self, vectors):
        result_text = ""
        for vector in vectors:
            for num in vector:
                result_text += chr(num + ord('A'))
        return result_text

    def _apply_cipher(self, text, matrix):
       vectors = self._prepare_text(text)
        
        processed_vectors = []
        for vector in vectors:
            new_vector = np.dot(vector, matrix) % ALPHABET_SIZE
            processed_vectors.append(new_vector.tolist())
            
        return self._vectors_to_text(processed_vectors)

    def encrypt(self, plaintext):
        return self._apply_cipher(plaintext, self.key)

    def decrypt(self, ciphertext):
        return self._apply_cipher(ciphertext, self.inverse_key)


def main():
    print("Welcome to the Hill Cipher Tool (Using NumPy)")
    print("This program encrypts and decrypts text using a 2x2 key.")
    print("---------------------------------------------")

    default_key = [[5, 8], [17, 3]]
    
    print(f"Using the default 2x2 key:\n{np.array(default_key)}\n")
    
    try:
        cipher = HillCipher(default_key)
    except ValueError as e:
        print(f"Fatal Error: The default key is invalid. {e}")
        sys.exit(1) 
    while True:
        print("\nWhat would you like to do?")
        choice = input("1. Encrypt a message\n2. Decrypt a message\n3. Exit\nEnter your choice (1, 2, or 3): ")
        
        if choice == '1':
            plaintext = input("Enter the message to encrypt: ")
            encrypted_text = cipher.encrypt(plaintext)
            print("\n--- Encryption Result ---")
            print(f"Original:   '{plaintext}'")
            print(f"Encrypted:  '{encrypted_text}'")
            print("-------------------------")
            
        elif choice == '2':
            ciphertext = input("Enter the message to decrypt: ")
            decrypted_text = cipher.decrypt(ciphertext)
            print("\n--- Decryption Result ---")
            print(f"Ciphertext: '{ciphertext}'")
            print(f"Decrypted:  '{decrypted_text}'")
            print("-------------------------")
            
        elif choice == '3':
            print("Thank you for using the Hill Cipher tool. Goodbye!")
            break
            
        else:
            print("That's not a valid option. Please enter 1, 2, or 3.")
```
**3.2  Easy Frequency Analysis question where each letter is replaced by an emoji**
Nonsense Novels — Stephen Leacock

**3.3 Spiral cipher**
taskphase{4r73m1s_n0_fOWL_PL4YPL5y}


