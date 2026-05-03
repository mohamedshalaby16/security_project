
n=143991606075158483660871570161405209117
e=65537
c=34130411904650996210426832018051041635



p= 11607228028223627369
q= 12405339649142310293

phi=(p-1)*(q-1)
d=pow(e,-1,phi)
m=pow(c,d,n)                                  #8 bits =1byte
flag_bytes=m.to_bytes((m.bit_length() + 7) // 8, 'big') #+7 rounds up to the nearest byte
flag=flag_bytes.decode()
print(flag)