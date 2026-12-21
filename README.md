build the project with

```
cmake -S . -B build
cmake --build build
```

the NtQuerySystemEnvironmentValueEx check requires administrator privileges, the other ones can fully run from a basic user account