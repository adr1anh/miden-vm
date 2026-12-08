//! Prepared execution shared by the VM and precompile registries.

/// Keep the prepared expressions in a fixed-size array for the selected source variant.
/// Symbolic builders and concrete sessions both dispatch to the same generated row function.
macro_rules! define_dispatch {
    ($wrapper:ident, $source:ident, $prepared:ident, [$($generics:tt)*] $extension:ty;
        $($variant:ident => ($precompute:ident, $eval:ident, $terms:ident)),+ $(,)?
    ) => {
        /// Expressions prepared for one pass of a particular AIR.
        pub enum $prepared<E> {
            $($variant([E; generated::$terms]),)+
        }

        impl<E> $prepared<E> {
            fn evaluate<S: miden_stark::air::AssertionSink<F = Felt, ExtExpr = E>>(
                &self,
                source: $source,
                frame: &miden_stark::air::Frame<'_, S>,
                inputs: miden_stark::air::Inputs<'_, S>,
                sink: &mut S,
            ) {
                match (source, self) {
                    $(($source::$variant, Self::$variant(terms)) => {
                        generated::$eval(frame, inputs, sink, terms);
                    },)+
                    _ => panic!("prepared expressions belong to a different AIR variant"),
                }
            }
        }

        impl $($generics)* AirKernel<Felt, $extension> for $wrapper {
            type Prepared<B: Algebra<Felt>, E: Algebra<B>> = $prepared<E>;

            fn prepare<B: Algebra<Felt>, E: Algebra<B>>(
                &self,
                inputs: UniformInputs<'_, B, E>,
            ) -> $prepared<E> {
                match self.0 {
                    $($source::$variant => $prepared::$variant(generated::$precompute(inputs)),)+
                }
            }

            fn eval<AB: LiftedAirBuilder<F = Felt>>(
                &self,
                builder: &mut AB,
                prepared: &$prepared<AB::ExprEF>,
            ) {
                miden_stark::air::with_builder_frame(
                    self.preprocessed_width(),
                    builder,
                    |frame, inputs, sink| prepared.evaluate(self.0, frame, inputs, sink),
                );
            }

            fn eval_row<S: miden_stark::air::AssertionSink<F = Felt>>(
                &self,
                frame: &miden_stark::air::Frame<'_, S>,
                inputs: miden_stark::air::Inputs<'_, S>,
                sink: &mut S,
                prepared: &$prepared<S::ExtExpr>,
            ) {
                prepared.evaluate(self.0, frame, inputs, sink);
            }

            fn descriptor(&self) -> Cow<'_, miden_stark::air::AirDescriptor<Felt>> {
                Cow::Borrowed(descriptors::get(*self))
            }

            fn constraint_degree(&self) -> ConstraintDegrees {
                generated_degrees(*self)
            }
        }
    };
}

pub(crate) use define_dispatch;
