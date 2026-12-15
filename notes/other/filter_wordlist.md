### Filter wordlist with password criteria

In this example, password >= 7 characters and with 3/4 of character families.
```
awk 'length>=7 {
  c=0
  if(/[a-z]/)c++; if(/[A-Z]/)c++; if(/[0-9]/)c++; if(/[^a-zA-Z0-9]/)c++
  if(c>=3) print
}' rockyou.txt > filtered.txt
```
