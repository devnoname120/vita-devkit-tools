"""Tokenize Windows command lines used by the PSP2 SDK."""

# String.Trim() applies the managed whitespace set before CommandLineToArgvW.
MANAGED_SPACE = (
    '\t\n\v\f\r \x85\xa0\u1680'
    '\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a'
    '\u2028\u2029\u202f\u205f\u3000'
)


def split_sdk_args(line):
    return _split_windows_args(line.strip(MANAGED_SPACE))


def split_load_process_args(line):
    # LoadProcessEx supplies a program name for CommandLineToArgvW, then
    # forwards only the arguments. It passes the BSTR without trimming it.
    return _split_windows_args('fake.exe ' + line)[1:]


def _split_windows_args(line):
    text = line.partition('\0')[0]
    if not text:
        return []
    # The first argument has the separate program-name grammar.
    if text[0] == '"':
        end = text.find('"', 1)
        if end < 0:
            return [text[1:]]
        arguments = [text[1:end]]
    else:
        end = next((index for index, char in enumerate(text) if ord(char) <= 0x20), len(text))
        arguments = [text[:end]]

    index = end + 1
    while index < len(text):
        while index < len(text) and text[index] in ' \t':
            index += 1
        if index == len(text):
            break
        word, quoted = [], False
        while index < len(text):
            start = index
            while index < len(text) and text[index] == '\\':
                index += 1
            slashes = index - start
            char = text[index:index + 1]
            if char == '"':
                word.append('\\' * (slashes // 2))
                if slashes % 2:
                    word.append('"')
                else:
                    if quoted and text[index:index + 2] == '""':
                        word.append('"')
                        index += 1
                    quoted = not quoted
            else:
                word.append('\\' * slashes)
                if not char or (char in ' \t' and not quoted):
                    break
                word.append(char)
            index += 1
        arguments.append(''.join(word))
    return arguments
