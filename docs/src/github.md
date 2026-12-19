# Use a GitHub token

Save a GitHub personal access token once, then check it from a script that
contains no token. You need an existing token, an interactive Julia REPL and
an internet connection for the request. Replace `alice` with your username
throughout. The target `my-script/github` is a local name you choose.

## 1. Save the token in the REPL

Julia's built-in `Base.getpass` shows the prompt `GitHub token` and returns a
temporary buffer. Paste your token at the prompt and press Enter.

On Julia 1.13 and earlier, as well as 1.14.0-beta1, `Base.getpass` can
[ignore Backspace and drop non-ASCII characters](https://github.com/JuliaLang/julia/pull/64307). Paste
your ASCII token in one go. If you make a mistake, run `Base.shred!(token)`
and start over before saving. For non-ASCII secrets, use a different input
method on affected versions. On Windows, [Julia warns](https://github.com/JuliaLang/julia/blob/v1.10.0/base/util.jl#L257-L265)
that the terminal may display what you type.

```julia
using Keyring

token = Base.getpass("GitHub token")
```

Once you have entered the token, save it. The `finally` block wipes the input
buffer even if saving fails. It leaves the saved entry in the OS store.

```julia
try
    isempty(token) && error("No token entered")
    set_credential("my-script/github", "alice", token)
finally
    Base.shred!(token)
end
```

## 2. Check the token in a new session

Save the following as `github_status.jl`. The script retrieves the token and
sends it to [GitHub's authenticated user endpoint](https://docs.github.com/en/rest/users/users#get-the-authenticated-user).
It discards the response body and prints only the HTTP status code.

```julia
using Keyring
using Downloads

function github_status()
    credential = get_credential("my-script/github", "alice")
    if isnothing(credential)
        error("Save your GitHub token first")
    end

    response = Downloads.request(
        "https://api.github.com/user",
        headers = ["Authorization" => "Bearer " * credential.secret],
        output = devnull,
    )
    return response.status
end

println(github_status())
```

Restart Julia in the same project and directory, then run

```julia
include("github_status.jl")
```

| Output | What to do |
| --- | --- |
| `200` | GitHub accepted the token. You can reuse the script. |
| `401` | Check that the token is valid. Repeat step 1 to replace it, then run the script again. |
| `403` | GitHub refused the request. Check access restrictions and rate limits. |
| `Save your GitHub token first` | Check that the target and username match step 1 exactly. No request was sent. |

The token and HTTP header in this script are ordinary strings that cannot be
wiped. Avoid printing them or enabling request tracing. See [Usage](usage.md)
for an example that works directly with a temporary buffer.

## 3. Remove the saved copy

When you no longer need the token on this computer, run

```julia
using Keyring

delete_credential("my-script/github", "alice")
```

This returns `true` if an entry was removed and `false` if it was already absent.
Deleting the local copy leaves the token valid at GitHub. Revoke it there to
stop anyone from using it.
