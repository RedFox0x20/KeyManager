# The software security key from the tests of OpenSSH, so that our tests never
# need a real one. It offers no protection at all.
{ openssh }:

openssh.overrideAttrs (old: {
  pname = "sk-dummy";
  outputs = [ "out" ];
  postPatch = (old.postPatch or "") + ''
    file=regress/misc/sk-dummy/sk-dummy.c
    # Drop the last function, and put ours around the other two.
    sed -i -e '/^sk_load_resident_keys(/,$d' \
      -e 's/^sk_enroll(/dummy_enroll(/' -e 's/^sk_sign(/dummy_sign(/' $file
    sed -i '$d' $file
    cat ${./sk-dummy.c} >> $file
  '';
  buildPhase = ''
    make openbsd-compat/libopenbsd-compat.a
    make regress-prep regress/misc/sk-dummy/sk-dummy.so
  '';
  doCheck = false;
  doInstallCheck = false;
  installPhase = ''
    install -D regress/misc/sk-dummy/sk-dummy.so $out/lib/sk-dummy.so
  '';
  postInstall = "";
  postFixup = "";
})
